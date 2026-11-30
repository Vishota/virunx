// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vishota — https://run.vishota.com · license text and the attribution term: LICENSE
// Адрес посетителя за mDNS-именем (RFC 6762).
//
// Браузер прячет адрес посетителя в host-кандидате за именем «<uuid>.local».
// libdatachannel такие имена не разрешает, и клиент мог лишь отвечать на
// входящие проверки посетителя. Когда входящий UDP машине закрыт — на Windows
// правило файрвола есть не у каждой программы, которая поднимает туннель, —
// прямое соединение из той же сети не собиралось, хотя из другой собиралось.
// Здесь клиент сам спрашивает адрес в multicast и подставляет его в кандидат:
// первую проверку шлёт клиент, а ответы на инициированный им обмен файрвол
// пропускает.

import dgram from 'node:dgram';
import os from 'node:os';

const MDNS_PORT = 5353;
const MDNS_GROUP = '224.0.0.251';
/** ответ в той же сети приходит за миллисекунды; дольше ждать незачем */
const RESOLVE_TIMEOUT_MS = 1000;
const RETRY_AFTER_MS = 250;
const CACHE_MS = 60_000;
/** имени не оказалось в этой сети — не переспрашивать каждый кандидат */
const MISS_MS = 5000;
/** сокету не досталось порта (занят без общего доступа) — не пробовать каждую попытку */
const COOLDOWN_MS = 30_000;

/** так браузеры называют скрытый адрес: UUID и «.local» */
const HIDDEN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.local$/i;
/** строка кандидата — отдельная или в описании: «[a=]candidate:… 1 udp <приоритет> <адрес> <порт> typ host …» */
const LINE = /(a=)?(candidate:\S+ \d+ udp \d+ )([0-9a-f-]{36}\.local)( \d+ typ host\b)/gi;

export function isHiddenName(address: string): boolean {
  return HIDDEN.test(address);
}

/** mDNS-имена в кандидате или в описании */
export function hiddenNames(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(LINE)) out.add(m[3].toLowerCase());
  return [...out];
}

/** подставить разрешённые адреса; строки без адреса остаются как были */
export function withResolved(text: string, ips: Map<string, string>): string {
  return text.replace(LINE, (all, a: string | undefined, pre: string, name: string, post: string) => {
    const ip = ips.get(name.toLowerCase());
    return ip ? `${a ?? ''}${pre}${ip}${post}` : all;
  });
}

function query(name: string): Buffer {
  const parts = name.split('.').map((label) => {
    const bytes = Buffer.from(label, 'utf8');
    return Buffer.concat([Buffer.from([bytes.length]), bytes]);
  });
  return Buffer.concat([
    // идентификатор 0, флаги 0, один вопрос
    Buffer.from([0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ...parts,
    Buffer.from([0]),
    // тип A, класс IN
    Buffer.from([0, 1, 0, 1]),
  ]);
}

/** пропустить имя (метки или указатель сжатия) */
function skipName(msg: Buffer, at: number): number {
  for (;;) {
    if (at >= msg.length) return msg.length;
    const len = msg[at];
    if ((len & 0xc0) === 0xc0) return at + 2;
    if (len === 0) return at + 1;
    at += 1 + len;
  }
}

function readName(msg: Buffer, at: number): string {
  const labels: string[] = [];
  let hops = 0;
  for (;;) {
    if (at >= msg.length) break;
    const len = msg[at];
    if ((len & 0xc0) === 0xc0) {
      if (at + 1 >= msg.length || hops++ > 0) break;
      at = ((len & 0x3f) << 8) | msg[at + 1];
      continue;
    }
    if (len === 0) break;
    labels.push(msg.subarray(at + 1, at + 1 + len).toString('utf8'));
    at += 1 + len;
  }
  return labels.join('.');
}

/** адресные записи ответа: имя → адрес */
function addressRecords(msg: Buffer): { name: string; ip: string }[] {
  const out: { name: string; ip: string }[] = [];
  if (msg.length < 12) return out;
  const questions = msg.readUInt16BE(4);
  const answers = msg.readUInt16BE(6);
  let at = 12;
  for (let i = 0; i < questions; i++) at = skipName(msg, at) + 4;
  for (let i = 0; i < answers && at + 10 <= msg.length; i++) {
    const name = readName(msg, at);
    at = skipName(msg, at);
    const type = msg.readUInt16BE(at);
    const length = msg.readUInt16BE(at + 8);
    at += 10;
    if (type === 1 && length === 4 && at + 4 <= msg.length) {
      out.push({ name: name.toLowerCase(), ip: `${msg[at]}.${msg[at + 1]}.${msg[at + 2]}.${msg[at + 3]}` });
    }
    at += length;
  }
  return out;
}

interface Waiter {
  resolve(ip: string | null): void;
  timer: NodeJS.Timeout;
}

export interface MdnsOptions {
  /** порт multicast DNS; другой — только для тестов */
  port?: number;
  timeoutMs?: number;
  retryMs?: number;
  cacheMs?: number;
}

export class MdnsResolver {
  private socket: dgram.Socket | null = null;
  private readonly waiters = new Map<string, Waiter[]>();
  private readonly cache = new Map<string, { ip: string | null; at: number; ttl: number }>();
  private downUntil = 0;
  private readonly port: number;
  private readonly timeoutMs: number;
  private readonly retryMs: number;
  private readonly cacheMs: number;

  constructor(opts: MdnsOptions = {}) {
    this.port = opts.port ?? MDNS_PORT;
    this.timeoutMs = opts.timeoutMs ?? RESOLVE_TIMEOUT_MS;
    this.retryMs = opts.retryMs ?? RETRY_AFTER_MS;
    this.cacheMs = opts.cacheMs ?? CACHE_MS;
  }

  get busy(): boolean {
    return this.socket !== null;
  }

  /** адрес скрытого имени или null: имени нет в этой сети либо сокету не досталось порта */
  resolve(name: string): Promise<string | null> {
    if (!isHiddenName(name)) return Promise.resolve(null);
    const key = name.toLowerCase();
    const hit = this.cache.get(key);
    if (hit && Date.now() - hit.at < hit.ttl) return Promise.resolve(hit.ip);
    if (Date.now() < this.downUntil) return Promise.resolve(null);
    return new Promise((resolve) => {
      const list = this.waiters.get(key) ?? [];
      list.push({ resolve, timer: setTimeout(() => this.finish(key, null), this.timeoutMs) });
      this.waiters.set(key, list);
      if (this.socket) {
        this.ask(key);
        return;
      }
      this.open();
    });
  }

  close(): void {
    for (const key of [...this.waiters.keys()]) this.finish(key, null);
    const sock = this.socket;
    this.socket = null;
    try {
      sock?.close();
    } catch {
      /* not open */
    }
  }

  private finish(key: string, ip: string | null): void {
    const list = this.waiters.get(key);
    this.waiters.delete(key);
    if (list) this.cache.set(key, { ip, at: Date.now(), ttl: ip ? this.cacheMs : MISS_MS });
    for (const w of list ?? []) {
      clearTimeout(w.timer);
      w.resolve(ip);
    }
  }

  private ask(key: string): void {
    const sock = this.socket;
    if (!sock) return;
    try {
      sock.send(query(key), MDNS_PORT, MDNS_GROUP);
    } catch {
      /* the socket is closing */
    }
    setTimeout(() => {
      if (this.socket === sock && this.waiters.has(key)) this.ask(key);
    }, this.retryMs).unref?.();
  }

  /** один сокет на весь туннель: открывается при первом скрытом имени */
  private open(): void {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    this.socket = sock;
    sock.on('message', (msg) => {
      if (this.socket !== sock) return;
      for (const rec of addressRecords(msg)) {
        if (this.waiters.has(rec.name)) this.finish(rec.name, rec.ip);
      }
    });
    sock.on('error', () => {
      if (this.socket !== sock) return;
      this.fail(sock);
    });
    sock.on('listening', () => {
      if (this.socket !== sock) return;
      // группа на каждом интерфейсе: посетитель может быть в любой из сетей машины
      try {
        sock.addMembership(MDNS_GROUP);
        sock.setMulticastLoopback(true);
      } catch {
        // без членства в группе ответов не будет: сокет закрывается, чтобы не мешать
        this.fail(sock);
        return;
      }
      for (const list of Object.values(os.networkInterfaces())) {
        for (const iface of list ?? []) {
          // интерфейс без multicast (виртуальный адаптер) не мешает остальным
          if (iface.family === 'IPv4' && !iface.internal) {
            try {
              sock.addMembership(MDNS_GROUP, iface.address);
            } catch {
              /* this interface does not take multicast */
            }
          }
        }
      }
    });
    sock.bind(this.port, () => {
      if (this.socket !== sock) return;
      for (const key of this.waiters.keys()) this.ask(key);
    });
  }

  /** порт не достался: все ждущие получают «нет», следующая попытка — через паузу */
  private fail(sock: dgram.Socket): void {
    this.socket = null;
    this.downUntil = Date.now() + COOLDOWN_MS;
    for (const key of [...this.waiters.keys()]) this.finish(key, null);
    try {
      sock.close();
    } catch {
      /* already closed */
    }
  }
}
