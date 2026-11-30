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
//
// Как спрашивать — проверено на машине с Wi-Fi и двумя виртуальными адаптерами
// (Hyper-V, WSL).
// • Один сокет на порт 5353, как у браузеров и системного клиента: вопрос должен
//   идти с этого порта — на вопрос с другого порта браузеры не отвечают.
// • Вопрос уходит через каждый интерфейс: в группу и широковещательно в его
//   подсеть. Первая версия слала только multicast в группу — телефон владельца
//   его не получил; широковещательную копию устройства в Wi-Fi получают (так
//   ответили Edge и Android-устройство той же сети). Интерфейсы обходятся по
//   очереди, с ожиданием отправки: отправка асинхронная, и подряд заданные
//   интерфейсы все уходят через последний (поймано: три копии ушли через
//   виртуальный адаптер WSL, ни одной через Wi-Fi).
// • Ответ браузер шлёт в группу, и слышит его каждый, кто вступил в группу на
//   своём интерфейсе. Членство открывается на адресе каждого интерфейса и
//   только так: членство «по умолчанию» вместе с членством на адресе не живёт
//   (второе даёт EINVAL). Сокет на адресе интерфейса вместо «0.0.0.0» не
//   годится: на Windows он забирает у остальных программ все unicast-ответы
//   на этот порт.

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
/** порту не досталось сокета (занят без общего доступа) — не пробовать каждую попытку */
const COOLDOWN_MS = 30_000;
/** сети нужно время, чтобы что-нибудь ответить в multicast; раньше сеть не считается молчащей */
const SILENT_AFTER_MS = 15_000;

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

/** широковещательный адрес подсети интерфейса; без маски — неизвестен */
function subnetBroadcast(address: string, netmask: string | undefined): string | null {
  const a = address.split('.').map(Number);
  const m = (netmask ?? '').split('.').map(Number);
  if (a.length !== 4 || m.length !== 4 || [...a, ...m].some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return a.map((v, i) => (v | (255 ^ m[i])) & 255).join('.');
}

/** IPv4-сети этой машины: по одной на адрес интерфейса */
function localNetworks(): { address: string; broadcast: string | null }[] {
  const out: { address: string; broadcast: string | null }[] = [];
  const seen = new Set<string>();
  for (const list of Object.values(os.networkInterfaces())) {
    for (const iface of list ?? []) {
      if (iface.family !== 'IPv4' || iface.internal || seen.has(iface.address)) continue;
      seen.add(iface.address);
      out.push({ address: iface.address, broadcast: subnetBroadcast(iface.address, iface.netmask) });
    }
  }
  return out;
}

interface Waiter {
  resolve(ip: string | null): void;
  timer: NodeJS.Timeout;
}

/** почему последний поиск кончился ничем — читается по журналу клиента */
export type MdnsMiss = 'down' | 'silent' | 'no-answer';

export interface MdnsOptions {
  /** порт multicast DNS; другой — только для тестов */
  port?: number;
  timeoutMs?: number;
  retryMs?: number;
  cacheMs?: number;
}

export class MdnsResolver {
  private readonly waiters = new Map<string, Waiter[]>();
  private readonly cache = new Map<string, { ip: string | null; at: number; ttl: number }>();
  private socket: dgram.Socket | null = null;
  private downUntil = 0;
  /** адреса интерфейсов, на которых сокет вступил в группу */
  private readonly joined = new Set<string>();
  /** когда открылся сокет: с этого момента сеть успевает что-нибудь ответить в multicast */
  private openedAt = 0;
  /** ответы mDNS, услышанные с тех пор: молчит ли сеть вообще */
  private heard = 0;
  private lastMissValue: MdnsMiss = 'no-answer';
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

  /** почему последний поиск кончился ничем */
  get lastMiss(): MdnsMiss {
    return this.lastMissValue;
  }

  /** адрес скрытого имени или null: имени нет в этой сети либо порту не досталось сокетов */
  resolve(name: string): Promise<string | null> {
    if (!isHiddenName(name)) return Promise.resolve(null);
    const key = name.toLowerCase();
    const hit = this.cache.get(key);
    if (hit && Date.now() - hit.at < hit.ttl) return Promise.resolve(hit.ip);
    if (Date.now() < this.downUntil) {
      this.lastMissValue = 'down';
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      const waiter: Waiter = { resolve, timer: setTimeout(() => this.finish(key, null), this.timeoutMs) };
      const list = this.waiters.get(key);
      if (list) {
        // уже спрашивают — новый ждущий присоединяется
        list.push(waiter);
        return;
      }
      this.waiters.set(key, [waiter]);
      // первый вопрос — сразу; сокет ещё не открыт — сразу после открытия
      if (this.socket) this.ask(key);
      else this.open();
      const tick = (): void => {
        if (!this.waiters.has(key)) return;
        this.ask(key);
        setTimeout(tick, this.retryMs).unref?.();
      };
      setTimeout(tick, this.retryMs).unref?.();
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
    if (!list) return;
    this.waiters.delete(key);
    this.cache.set(key, { ip, at: Date.now(), ttl: ip ? this.cacheMs : MISS_MS });
    if (ip === null) {
      this.lastMissValue = !this.socket
        ? 'down'
        : !this.heard && Date.now() - this.openedAt > SILENT_AFTER_MS
          ? 'silent'
          : 'no-answer';
    }
    for (const w of list) {
      clearTimeout(w.timer);
      w.resolve(ip);
    }
  }

  /** один вопрос через каждый интерфейс: в группу и широковещательно в его подсеть */
  private ask(key: string): void {
    const sock = this.socket;
    if (!sock) return;
    void this.spread(sock, query(key), localNetworks());
  }

  /** интерфейсы по очереди, следующий — только когда предыдущий пакет ушёл: отправка
   *  асинхронная, и подряд заданные интерфейсы все уходят через последний (поймано
   *  на Windows: три копии ушли через виртуальный адаптер, ни одной через Wi-Fi) */
  private async spread(sock: dgram.Socket, packet: Buffer, nets: { address: string; broadcast: string | null }[]): Promise<void> {
    const send = (port: number, address: string): Promise<void> =>
      new Promise((done) => {
        try {
          sock.send(packet, port, address, () => done());
        } catch {
          done();
        }
      });
    for (const net of nets) {
      if (this.socket !== sock) return;
      this.join(net.address);
      try {
        sock.setMulticastInterface(net.address);
      } catch {
        /* нет multicast на этом интерфейсе — копия в подсеть всё равно уходит */
      }
      await send(this.port, MDNS_GROUP);
      if (net.broadcast) await send(this.port, net.broadcast);
    }
  }

  /** вступить в группу на интерфейсе, если ещё не: новый интерфейс слышен с этого момента */
  private join(address: string): void {
    if (this.joined.has(address)) return;
    try {
      this.socket?.addMembership(MDNS_GROUP, address);
      this.joined.add(address);
    } catch {
      /* этот интерфейс multicast не принимает: ответы в группу на нём не слышны */
    }
  }

  private hear(msg: Buffer): void {
    if (msg.length < 12) return;
    // ответы, не вопросы: чужие вопросы сеть не оживляют
    if (msg[2] & 0x80) this.heard += 1;
    for (const rec of addressRecords(msg)) {
      if (this.waiters.has(rec.name)) this.finish(rec.name, rec.ip);
    }
  }

  /** сокет открывается при первом скрытом имени и живёт, пока жив туннель */
  private open(): void {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    this.socket = sock;
    this.joined.clear();
    sock.on('message', (msg) => this.hear(msg));
    sock.on('error', () => this.fail(sock));
    try {
      sock.bind(this.port, () => {
        if (this.socket !== sock) return;
        this.openedAt ||= Date.now();
        try {
          sock.setMulticastTTL(255);
          sock.setBroadcast(true);
        } catch {
          /* параметры остались по умолчанию */
        }
        for (const key of [...this.waiters.keys()]) this.ask(key);
      });
    } catch {
      this.fail(sock);
    }
  }

  /** порт не достался: сокет закрывается, ждущие получают «нет», следующая попытка — через паузу */
  private fail(sock: dgram.Socket): void {
    if (this.socket !== sock) return;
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
