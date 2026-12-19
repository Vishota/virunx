// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vishota — https://run.vishota.com · license text and the attribution term: LICENSE
// P2P bridge: WebRTC DataChannels посетителей ↔ движок туннеля (p2p-plan §4).
//
// node-datachannel — опциональная зависимость: если не загрузился (нет prebuilt),
// туннель работает как раньше, p2p-возможность просто не анонсируется
// (hello без `p2p: true`). Клиент — answering side: посетитель (страница) шлёт
// offer через сигналинг релея, здесь поднимается PeerConnection и принимается
// DataChannel.
//
// Протокол по DC — тот же, что relay↔клиент: JSON-control текстовыми
// сообщениями, бинарные фреймы [kind:1][ridLen:1][rid][payload]. Запросы
// попадают в те же хендлеры, ответы уходят через ctx.channel (Channel ниже).
//
// Соединений на посетителя несколько (P2P_CONNS, UD-068): страница открывает
// первое, как раньше, и по ответу на его оффер (`conns`) — добавленные; их
// сигнальные сообщения помечены номером `k`. Запрос идёт по одному соединению:
// ответ уходит через тот же Channel, что принёс запрос.
//
// Большой ответ раскладывается по всем соединениям посетителя (Stripe, UD-070;
// p2p-plan, п. 7): у соединения предел отдачи на мобильной сети. Только если
// страница объявила умение (`stripe: 1` в первом оффере) и соединений два или
// больше; ответ с известной длиной до STRIPE_MIN и WebSocket — по одному, как раньше.
//
// Flow control: credit-окна — механизм шейпера релея, в p2p их нет. Здесь
// backpressure по SCTP-буферу канала (bufferedAmount): frame() возвращает false,
// туннель ставит локальный ответ на паузу до ready(). Возобновление — по событию
// библиотеки «буфер опустел до порога» (drained); таймер движка остаётся
// страховкой на случай, когда события нет.

import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import {
  type AckMsg,
  type ControlMsg,
  type ReqMsg,
  type RespStartMsg,
  type SignalCloseMsg,
  type SignalMsg,
  FrameKind,
  STRIPE_CTRL,
  decodeFrame,
  encodeFrame,
  parseControl,
} from '@virun/proto';
import { MdnsResolver, hiddenNames, withResolved } from './mdns';

interface NdcDataChannel {
  sendMessage(msg: string): boolean;
  sendMessageBinary(buffer: Buffer): boolean;
  onMessage(cb: (msg: string | Buffer | ArrayBuffer) => void): void;
  onClosed(cb: () => void): void;
  bufferedAmount(): number;
  close(): void;
  /** есть с node-datachannel 0.33; в более старой версии остаётся опрос таймером */
  setBufferedAmountLowThreshold?(size: number): void;
  onBufferedAmountLow?(cb: () => void): void;
}
interface NdcCandidate {
  address: string;
  port: number;
  type: string;
}

interface NdcPeerConnection {
  onLocalDescription(cb: (sdp: string, type: string) => void): void;
  onLocalCandidate(cb: (candidate: string, mid: string) => void): void;
  onDataChannel(cb: (dc: NdcDataChannel) => void): void;
  setRemoteDescription(sdp: string, type: string): void;
  addRemoteCandidate(candidate: string, mid: string): void;
  iceState(): string;
  /** null, пока ICE не выбрал пару */
  getSelectedCandidatePair(): { local: NdcCandidate; remote: NdcCandidate } | null;
  close(): void;
}
interface NdcModule {
  PeerConnection: new (label: string, config: { iceServers: string[] }) => NdcPeerConnection;
  cleanup(): void;
}

function loadWebRtc(): NdcModule | null {
  try {
    // динамический require: пакет опциональный, его может не быть
    const req = createRequire(__filename);
    return req('node-datachannel') as NdcModule;
  } catch {
    return null;
  }
}

function toBuf(data: Buffer | Uint8Array | ArrayBuffer): Buffer {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof Uint8Array) return Buffer.from(data);
  return Buffer.from(data as ArrayBuffer);
}

/** канал источника запроса: relay-WS или WebRTC DataChannel посетителя.
 *  Ответы на запрос уходят в ТУТ ЖЕ источник (resp-start/frame/close) */
export interface Channel {
  /** relay-канал умирает вместе с WS (failCtxs); p2p-каналы живут своей жизнью */
  relay: boolean;
  ctrl(msg: ControlMsg): void;
  /** false = буфер канала переполнен, вызвать позже (после ready()) */
  frame(kind: number, rid: string, payload: Buffer): boolean;
  /** уже закодированный кадр — одним сообщением, как есть (раскладка сама ставит вид и rid) */
  raw?(buf: Buffer): boolean;
  ready(): boolean;
  close(): void;
  label(): string;
}

export interface P2pCallbacks {
  /** signaling blob клиент → релей → посетитель */
  signal(vid: string, data: string): void;
  /** DC закрылся — label вида `p2p:<vid>`; раскладка ответа, оставшаяся без
   *  соединений, — `p2p:<vid>*<rid>` (UD-070) */
  channelClosed(label: string): void;
  /** control-сообщение от посетителя (req/req-end/abort) */
  control(msg: ControlMsg, chan: Channel): void;
  /** бинарный фрейм от посетителя (тело запроса) */
  frame(kind: number, rid: string, payload: Buffer): void;
  /** пора отчитаться статами в релей (DC открылся/закрылся; дальше по таймеру) */
  stats(): void;
  /** буфер канала опустел до половины — очередь этого канала уходит дальше без
   *  ожидания таймера движка (одна проверка в 300 мс держала канал на ~175 Мбит/с) */
  drained(chan: Channel): void;
  /** попытка посетителя получить прямой канал завершилась: ok — канал открыт,
   *  detail — выбранная пара; иначе reason и что видела эта машина (ICE,
   *  кандидаты) — «почему не p2p» читается по журналу клиента (UD-43) */
  outcome(vid: string, ok: boolean, reason: string, detail: string, sameIp: boolean): void;
}

/** self-report прямого трафика: дельты с прошлого отчёта, не кумулятив */
export interface P2pStats {
  bytesIn: number;
  bytesOut: number;
  /** обработанные запросы с прошлого отчёта */
  reqs: number;
  conns: number;
}

interface Link {
  /** 0 — первое соединение посетителя, дальше — добавленные (UD-068) */
  k: number;
  pc: NdcPeerConnection;
  dcs: Set<NdcDataChannel>;
  /** Channel открытого DC — по нему раскладка отдаёт кадры (UD-070) */
  chan?: Channel;
  /** кандидаты по типам: свои и посетителя */
  local: Record<string, number>;
  remote: Record<string, number>;
  timer: NodeJS.Timeout;
  /** посетитель скрыл адрес за mDNS-именем; сколько таких адресов удалось узнать */
  hiddenSeen: number;
  unhidden: number;
}

interface Session {
  links: Map<number, Link>;
  /** хоть один DC открылся — попытка удалась, закрытие сессии не неудача */
  opened: boolean;
  /** посетитель из той же сети, что и клиент (судя по релею) */
  sameIp: boolean;
  /** страница умеет собирать ответ, разложенный по соединениям (`stripe: 1` в первом оффере) */
  stripe: boolean;
  /** ответы в раскладке: rid → Stripe (UD-070) */
  stripes: Map<string, Stripe>;
  /** соединение → до каких пор оно в наказании (застряло, был повтор) */
  suspect: Record<number, number>;
  owner?: StripeOwner;
}

/** кандидаты по типам: "2 host, 1 srflx" — видно, донёс ли сигналинг адреса
 *  до обеих сторон и был ли у ICE шанс */
function noteCandidates(into: Record<string, number>, text: string): void {
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith('a=candidate:')) continue;
    const m = / typ (\w+)/.exec(line);
    const type = m ? m[1] : 'unknown';
    into[type] = (into[type] ?? 0) + 1;
  }
}

function summarize(types: Record<string, number>): string {
  const keys = Object.keys(types).sort();
  return keys.length ? keys.map((k) => `${types[k]} ${k}`).join(', ') : 'none';
}

const DC_BACKLOG_LIMIT = 4_000_000;
const DC_FRAME_MAX = 65_536;
/** сессия без единого DC за это время — ICE не пробился, убираем */
const HANDSHAKE_TIMEOUT_MS = 20_000;
/** соединений на посетителя (UD-068). У DataChannel предел на одно соединение: на
 *  мобильной сети телефона 15–30 Мбит/с, четыре соединения дают 99 % обычного HTTPS.
 *  Каждый запрос идёт по одному соединению — порядок внутри запроса сохраняется сам.
 *  Страница узнаёт число из ответа на первый оффер (`conns`) и открывает остальные
 *  сама; старая страница остаётся с одним соединением, как раньше */
export const P2P_CONNS = 4;

/** окно раскладки на один ответ: столько байт может уйти без подтверждения страницы —
 *  больше страница и не накопит. RFC 6182 §5.3 советует буфер приёма 2·ΣBW·RTT_max:
 *  четыре соединения по 15 Мбит/с и 250 мс — 3,75 МБ */
const STRIPE_WINDOW = 4_000_000;
/** ответ с известным content-length не длиннее идёт по одному соединению, как раньше:
 *  четыре кадра тела раскладывать нечего, а первое соединение только что принесло запрос */
const STRIPE_MIN = 256_000;
/** данных в одном кадре раскладки: кадр уходит одним сообщением до DC_FRAME_MAX, а кусок
 *  тела движка — 64 КиБ. Один кусок — один кадр, как в ответе по одному соединению */
const STRIPE_PART = 65_536;
/** младший кадр не подтверждён столько — его соединение считается застрявшим */
const STRIPE_RTX_MS = 600;
/** после повтора соединение столько времени получает меньше кадров */
const STRIPE_SUSPECT_MS = 3_000;

interface Member {
  k: number;
  chan: Channel;
}

interface PendingFrame {
  seq: number;
  data: Buffer;
  ctrl: boolean;
  /** соединение, которому кадр отдан; −1 — ждёт повтора */
  member: number;
}

/** что раскладка знает о посетителе: открытые соединения и штрафы планирования */
interface StripeOwner {
  /** только открытые соединения */
  members(): Member[];
  /** соединение застряло (был повтор по таймеру): несколько секунд кадров ему не дают */
  suspected(k: number): boolean;
  suspect(k: number): void;
  add(stripe: Stripe): void;
  remove(stripe: Stripe): void;
  /** окно ответа подвинулось — движок может слать дальше */
  drained(stripe: Stripe): void;
}

/** один ответ, разложенный по соединениям посетителя (UD-070). Для движка это Channel:
 *  resp-start, тело и resp-end приходят в ctrl()/frame(), здесь они получают номера и
 *  расходятся по соединениям; кадр живёт здесь, пока страница не подтвердит его номер
 *  (RFC 8684 §3.3.6). Пока ответ не разложен — это соединение запроса как есть */
class Stripe implements Channel {
  readonly relay = false;
  /** номер ответа: новый на каждый — повтор кадра 0 страница не примет за новый ответ */
  private readonly sid = randomBytes(4).readUInt32BE(0);
  private plain = true;
  private gone = false;
  private ended = false;
  private next = 0;
  /** всё младше доставлено странице по порядку */
  private acked = 0;
  private unacked = 0;
  private pending = new Map<number, PendingFrame>();
  /** кадры без соединения (все буферы полны или соединение закрылось) — уходят снова */
  private retry: PendingFrame[] = [];
  /** по каждому соединению — наибольший полученный страницей номер кадра */
  private got: number[] = [];
  private rtx: NodeJS.Timeout | null = null;
  private headAt = 0;
  private rr = 0;

  constructor(
    readonly rid: string,
    private readonly vid: string,
    /** соединение, по которому пришёл запрос */
    private readonly base: Channel,
    private readonly baseK: number,
    private readonly owner: StripeOwner
  ) {}

  get striped(): boolean {
    return !this.plain;
  }

  label(): string {
    return this.striped ? `p2p:${this.vid}*${this.rid}` : this.base.label();
  }

  ctrl(msg: ControlMsg): void {
    if (this.plain) {
      if (msg.t !== 'resp-start' || this.small(msg) || this.owner.members().length < 2) {
        this.base.ctrl(msg);
        return;
      }
      this.plain = false;
      this.owner.add(this);
    }
    if (msg.t === 'resp-end') this.ended = true;
    this.push(Buffer.from(JSON.stringify(msg), 'utf8'), true);
  }

  frame(kind: number, rid: string, payload: Buffer): boolean {
    if (this.plain || kind !== FrameKind.RespBody) return this.base.frame(kind, rid, payload);
    return this.push(payload, false);
  }

  ready(): boolean {
    return this.striped ? this.owner.members().some((m) => m.chan.ready()) : this.base.ready();
  }

  close(): void {
    this.forget();
  }

  /** подтверждение страницы: seq — что доставлено по порядку, got — что пришло по каждому
   *  соединению. Сверх отправленного не применяется: страница — чужая сторона */
  ack(msg: AckMsg): void {
    if (this.gone || this.plain) return;
    let moved = false;
    let advanced = false;
    const asked = Math.floor(Number(msg.seq));
    const seq = Math.min(Math.max(Number.isFinite(asked) ? asked : 0, 0), this.next);
    if (seq > this.acked) {
      this.acked = seq;
      moved = true;
      advanced = true;
      for (const [s, p] of this.pending) {
        if (s < seq) {
          this.pending.delete(s);
          this.unacked -= p.data.length;
        }
      }
    }
    if (Array.isArray(msg.got)) {
      msg.got.forEach((raw, k) => {
        // соединений у посетителя не больше P2P_CONNS; длиннее — чужая выдумка
        if (k >= P2P_CONNS || typeof raw !== 'number' || !Number.isFinite(raw)) return;
        const v = Math.min(Math.max(Math.floor(raw), -1), this.next);
        if (v <= (this.got[k] ?? -1)) return;
        this.got[k] = v;
        moved = true;
      });
    }
    if (!moved) return;
    // ответ забыт, только когда конец тоже подтверждён: подтверждение сверх
    // отправленного ничего не освобождает
    if (this.ended && this.pending.size === 0) {
      this.forget();
      return;
    }
    // простой считается для младшего кадра: он сменился — счёт с начала; пришло только
    // «получено по соединению» — младший кадр тот же, счёт не трогаем
    if (advanced) {
      this.headAt = Date.now();
      this.arm(true);
    }
    this.flush();
    this.owner.drained(this);
  }

  /** соединение закрылось: его кадры, ещё не подтверждённые по порядку, уходят снова по
   *  остальным — тот же номер, повтор страница отбрасывает (RFC 8684 §3.3.1) */
  memberGone(k: number): void {
    if (this.gone || this.plain) return;
    this.takeBack(k);
    this.flush();
  }

  /** кадры без соединения — в дорогу, пока соединения принимают */
  flush(): void {
    if (this.gone || this.retry.length === 0) return;
    const left: PendingFrame[] = [];
    for (const p of this.retry) if (!this.transmit(p)) left.push(p);
    this.retry = left;
  }

  forget(): void {
    if (this.gone) return;
    this.gone = true;
    if (this.rtx) clearTimeout(this.rtx);
    this.rtx = null;
    this.pending.clear();
    this.retry = [];
    this.unacked = 0;
    if (this.striped) this.owner.remove(this);
  }

  private small(msg: RespStartMsg): boolean {
    const len = msg.headers['content-length'];
    const n = typeof len === 'string' ? Number(len) : NaN;
    return Number.isFinite(n) && n >= 0 && n <= STRIPE_MIN;
  }

  /** false — окно ответа заполнено (или соединений не осталось): кадр остаётся у движка до ready() */
  private push(data: Buffer, ctrl: boolean): boolean {
    // пустое окно принимает любой кусок: иначе один кусок длиннее окна остановил бы ответ
    if (this.gone || (this.unacked > 0 && this.unacked + data.length > STRIPE_WINDOW)) return false;
    // кусок тела длиннее STRIPE_PART делится на кадры: кадр обязан уйти одним сообщением
    for (let off = 0; off < data.length || off === 0; off += STRIPE_PART) {
      const part = data.subarray(off, Math.min(off + STRIPE_PART, data.length));
      const p: PendingFrame = { seq: this.next++, data: part, ctrl, member: -1 };
      this.pending.set(p.seq, p);
      this.unacked += part.length;
      if (!this.transmit(p)) this.retry.push(p);
      // начало ответа или первый кадр после паузы: с этого момента считается простой
      if (p.seq === 0 || this.pending.size === 1) this.headAt = Date.now();
    }
    this.arm(false);
    return true;
  }

  /** кадр → соединение с наименьшим числом ещё не полученных по нему кадров; не принял
   *  буфером — следующее по счёту. Первый кадр ответа — по соединению запроса: оно
   *  только что принесло сам запрос */
  private transmit(p: PendingFrame): boolean {
    const members = this.owner.members();
    const order = members.map((m) => ({ m, score: this.score(m, p, members.length) }));
    order.sort((a, b) => a.score - b.score);
    this.rr = (this.rr + 1) % 1_000_000;
    const whole = Buffer.allocUnsafe(9 + p.data.length);
    whole.writeUInt32BE(this.sid, 0);
    whole.writeUInt32BE(p.seq, 4);
    whole[8] = p.ctrl ? STRIPE_CTRL : 0;
    p.data.copy(whole, 9);
    for (const { m } of order) {
      // кадр с заголовками длиннее DC_FRAME_MAX: уходит одним сообщением, без деления
      if (!m.chan.raw?.(encodeFrame(FrameKind.Striped, this.rid, whole))) continue;
      p.member = m.k;
      return true;
    }
    return false;
  }

  /** число кадров соединения, которые страница ещё не получила; при равенстве — по кругу.
   *  Застрявшему соединению — бесконечность: кадр достаётся ему, только когда других нет */
  private score(m: Member, p: PendingFrame, count: number): number {
    if (p.seq === 0) return m.k === this.baseK ? 0 : 1;
    if (this.owner.suspected(m.k)) return Infinity;
    let n = 0;
    const seen = this.got[m.k] ?? -1;
    for (const q of this.pending.values()) if (q.member === m.k && q.seq > seen) n++;
    return n + ((m.k + this.rr) % count) / 100;
  }

  private takeBack(k: number): void {
    if (k < 0) return;
    for (const p of this.pending.values()) {
      if (p.member === k) {
        p.member = -1;
        this.retry.push(p);
      }
    }
  }

  /** младший кадр не подтверждён STRIPE_RTX_MS — его соединение молчит: все его кадры
   *  уходят снова по остальным (RFC 8684 §3.3.6 — повтор на другом пути) */
  private rtxFire(): void {
    this.rtx = null;
    if (this.gone) return;
    const head = this.pending.get(this.acked);
    if (!head) return;
    if (head.member >= 0) {
      this.owner.suspect(head.member);
      this.takeBack(head.member);
      this.flush();
    }
    this.headAt = Date.now();
    this.arm(false);
  }

  private arm(restart: boolean): void {
    if (restart && this.rtx) {
      clearTimeout(this.rtx);
      this.rtx = null;
    }
    if (this.rtx || this.gone || this.pending.size === 0) return;
    this.rtx = setTimeout(() => this.rtxFire(), Math.max(0, STRIPE_RTX_MS - (Date.now() - this.headAt)));
    this.rtx.unref?.();
  }
}

export class P2pBridge {
  private readonly ndc: NdcModule | null;
  private readonly sessions = new Map<string, Session>();
  private bytesIn = 0;
  private bytesOut = 0;
  private reportedIn = 0;
  private reportedOut = 0;
  private reqs = 0;
  private reportedReqs = 0;
  private closed = false;

  constructor(
    private readonly cbs: P2pCallbacks,
    private iceServers: string[],
    private readonly mdns: MdnsResolver = new MdnsResolver()
  ) {
    this.ndc = loadWebRtc();
  }

  get available(): boolean {
    return this.ndc !== null;
  }

  setIceServers(servers: string[]): void {
    this.iceServers = servers;
  }

  /** байты и запросы с момента прошлого вызова + сколько DC открыто прямо сейчас */
  takeStats(): P2pStats {
    const bytesIn = Math.max(0, this.bytesIn - this.reportedIn);
    const bytesOut = Math.max(0, this.bytesOut - this.reportedOut);
    const reqs = Math.max(0, this.reqs - this.reportedReqs);
    this.reportedIn = this.bytesIn;
    this.reportedOut = this.bytesOut;
    this.reportedReqs = this.reqs;
    let conns = 0;
    for (const s of this.sessions.values()) for (const link of s.links.values()) conns += link.dcs.size;
    return { bytesIn, bytesOut, reqs, conns };
  }

  /** всё закрыть (Tunnel.stop): нативные PC держат event loop — чистим явно */
  closeAll(): void {
    this.closed = true;
    for (const vid of [...this.sessions.keys()]) this.drop(vid, 'shutdown');
    try {
      this.ndc?.cleanup();
    } catch {
      /* ignore */
    }
    this.mdns.close();
  }

  private drop(vid: string, reason: string): void {
    const s = this.sessions.get(vid);
    if (!s) return;
    this.sessions.delete(vid);
    this.failStripes(s);
    // канал так и не открылся — владелец видит, что видела эта машина (UD-43)
    const failed = !s.opened && !this.closed;
    const first = s.links.get(0) ?? s.links.values().next().value;
    let ice = '';
    if (failed && first) {
      try {
        ice = first.pc.iceState();
      } catch {
        /* pc is already closed */
      }
    }
    for (const link of s.links.values()) this.closeLink(link);
    if (failed && first) {
      this.cbs.outcome(
        vid,
        false,
        reason,
        `ice ${ice || 'unknown'} · candidates here ${summarize(first.local)}, visitor ${summarize(first.remote)}${this.hiddenNote(first)}`,
        s.sameIp
      );
    }
  }

  private closeLink(link: Link): void {
    clearTimeout(link.timer);
    for (const dc of link.dcs) {
      try {
        dc.close();
      } catch {
        /* ignore */
      }
    }
    try {
      link.pc.close();
    } catch {
      /* ignore */
    }
  }

  /** добавленное соединение не открылось за отведённое время: уходит одно, первое остаётся */
  private dropLink(s: Session, link: Link): void {
    if (s.links.get(link.k) !== link) return;
    s.links.delete(link.k);
    this.closeLink(link);
  }

  /** открытые соединения посетителя — раскладка выбирает среди них */
  private members(s: Session): Member[] {
    const out: Member[] = [];
    for (const link of s.links.values()) {
      if (link.chan && link.dcs.size > 0) out.push({ k: link.k, chan: link.chan });
    }
    return out;
  }

  /** взгляд раскладки на посетителя: соединения, штрафы, события движка */
  private ownerOf(s: Session): StripeOwner {
    if (!s.owner) {
      s.owner = {
        members: () => this.members(s),
        suspected: (k) => Date.now() < (s.suspect[k] ?? 0),
        suspect: (k) => {
          s.suspect[k] = Date.now() + STRIPE_SUSPECT_MS;
        },
        add: (stripe) => {
          s.stripes.get(stripe.rid)?.forget();
          s.stripes.set(stripe.rid, stripe);
        },
        remove: (stripe) => {
          if (s.stripes.get(stripe.rid) === stripe) s.stripes.delete(stripe.rid);
        },
        drained: (stripe) => this.cbs.drained(stripe),
      };
    }
    return s.owner;
  }

  /** канал ответа на запрос: обычный либо раскладка по соединениям (UD-070) — страница
   *  объявила умение, соединений два или больше, и это не WebSocket */
  private responseChannel(vid: string, s: Session, msg: ReqMsg, chan: Channel, k: number): Channel {
    if (!s.stripe || msg.upgrade || this.members(s).length < 2) return chan;
    s.stripes.get(msg.rid)?.forget();
    return new Stripe(msg.rid, vid, chan, k, this.ownerOf(s));
  }

  /** соединений не осталось или посетитель ушёл: ответы в раскладке кончены для движка */
  private failStripes(s: Session): void {
    for (const st of [...s.stripes.values()]) {
      const label = st.label();
      st.forget();
      this.cbs.channelClosed(label);
    }
  }

  /** signaling-сокет посетителя закрылся — релей просит убрать сессию */
  signalClose(vid: string): void {
    this.drop(vid, 'visitor-left');
  }

  /** blob от посетителя через релей (desc/ice); добавленные соединения помечены номером `k` */
  signal(msg: SignalMsg | SignalCloseMsg): void {
    if (msg.t === 'signal-close') {
      this.signalClose(msg.vid);
      return;
    }
    const ndc = this.ndc;
    if (!ndc || this.closed) return;
    let blob: { type?: string; sdp?: string; sdpType?: string; candidate?: string; mid?: string; k?: number; stripe?: number };
    try {
      blob = JSON.parse(msg.data);
    } catch {
      return;
    }

    const k = Math.floor(Number(blob.k)) > 0 ? Math.floor(Number(blob.k)) : 0;
    let s = this.sessions.get(msg.vid);
    let link = s?.links.get(k);
    if (!link) {
      if (blob.type !== 'desc' || !blob.sdp) return; // соединение открывает только offer
      if (k >= P2P_CONNS || (k > 0 && !s?.links.has(0))) return; // добавленные — после первого, и не больше P2P_CONNS
      const session: Session = s ?? {
        links: new Map(),
        opened: false,
        sameIp: false,
        stripe: blob.stripe === 1,
        stripes: new Map(),
        suspect: {},
      };
      try {
        link = this.openLink(ndc, msg.vid, session, k);
      } catch {
        /* библиотека не создала PeerConnection (не хватило ресурсов). Первое соединение —
         * неудача посетителя, и владелец о ней узнаёт; добавленное страница закроет сама
         * по таймауту. Сессия не остаётся: нечего убирать по таймауту */
        if (k === 0) this.cbs.outcome(msg.vid, false, 'no-webrtc', 'peer connection was not created', msg.sameIp === true);
        return;
      }
      if (!s) {
        s = session;
        this.sessions.set(msg.vid, s);
      }
    }
    if (!s) return; // соединение есть — значит, есть и сессия
    if (msg.sameIp === true) s.sameIp = true;
    try {
      if (blob.type === 'desc' && blob.sdp && blob.sdpType) {
        noteCandidates(link.remote, blob.sdp);
        // описание — сразу: ответ посетителя не ждёт адресов
        link.pc.setRemoteDescription(blob.sdp, blob.sdpType);
        // кандидаты в описании со скрытым адресом узнают его и добавляются отдельно
        let mid = '0';
        for (const line of blob.sdp.split(/\r?\n/)) {
          const own = /^a=mid:(\S+)/.exec(line);
          if (own) mid = own[1];
          if (line.startsWith('a=candidate:') && hiddenNames(line).length) this.accept(msg.vid, link, line, mid);
        }
      } else if (blob.type === 'ice' && blob.candidate) {
        // браузер шлёт без "a=", libdatachannel принимает с "a=" — нормализуем
        const cand = blob.candidate.startsWith('a=') ? blob.candidate : `a=${blob.candidate}`;
        noteCandidates(link.remote, cand);
        this.accept(msg.vid, link, cand, blob.mid ?? '0');
      }
    } catch {
      /* некорректный blob от посетителя — игнор */
    }
  }

  /** новое соединение посетителя: ответ и кандидаты уходят странице через релей */
  private openLink(ndc: NdcModule, vid: string, s: Session, k: number): Link {
    const pc = new ndc.PeerConnection(k ? `virun-${vid}-${k}` : `virun-${vid}`, { iceServers: this.iceServers });
    const link: Link = {
      k,
      pc,
      dcs: new Set(),
      local: {},
      remote: {},
      hiddenSeen: 0,
      unhidden: 0,
      timer: setTimeout(() => {
        if (link.dcs.size === 0) {
          if (k === 0) this.drop(vid, 'no-channel');
          else this.dropLink(s, link);
        }
      }, HANDSHAKE_TIMEOUT_MS),
    };
    s.links.set(k, link);
    // у добавленных соединений в каждом сообщении стоит номер; ответ на первый оффер
    // сообщает странице, сколько соединений будет
    const mark = k ? { k } : {};
    pc.onLocalDescription((sdp, type) => {
      this.cbs.signal(
        vid,
        JSON.stringify({ type: 'desc', sdpType: type, sdp, ...mark, ...(!k && type === 'answer' ? { conns: P2P_CONNS } : {}) })
      );
    });
    pc.onLocalCandidate((candidate, mid) => {
      noteCandidates(link.local, candidate);
      // libdatachannel отдаёт с префиксом "a=" — браузерный addIceCandidate ждёт без него
      this.cbs.signal(vid, JSON.stringify({ type: 'ice', candidate: candidate.replace(/^a=/, ''), mid, ...mark }));
    });
    pc.onDataChannel((dc) => {
      if (s.links.get(k) !== link) return;
      link.dcs.add(dc);
      clearTimeout(link.timer);
      this.wireChannel(vid, s, link, dc);
    });
    return link;
  }

  /** кандидат посетителя → в ICE, сразу. Адрес, скрытый браузером за
   *  mDNS-именем, клиент узнаёт сам (mdns.ts): иначе libdatachannel его не
   *  разрешит. Ждёт только сам такой кандидат — остальные идут, не дожидаясь
   *  его адреса: посетитель из другой сети приходит по своему публичному */
  private accept(vid: string, link: Link, cand: string, mid: string): void {
    const names = hiddenNames(cand);
    if (!names.length) return this.addCandidate(vid, link, cand, mid);
    link.hiddenSeen += names.length;
    void Promise.all(names.map((name) => this.mdns.resolve(name))).then((found) => {
      if (this.sessions.get(vid)?.links.get(link.k) !== link) return;
      const ips = new Map<string, string>();
      names.forEach((name, i) => {
        if (found[i]) ips.set(name, found[i]);
      });
      link.unhidden += ips.size;
      if (ips.size) this.addCandidate(vid, link, withResolved(cand, ips), mid);
    });
  }

  private addCandidate(vid: string, link: Link, cand: string, mid: string): void {
    if (this.sessions.get(vid)?.links.get(link.k) !== link) return;
    try {
      link.pc.addRemoteCandidate(cand, mid);
    } catch {
      /* некорректный кандидат — игнор */
    }
  }

  /** что стало со скрытым адресом посетителя и почему нет — читается по журналу клиента (UD-43, UD-058) */
  private hiddenNote(link: Link): string {
    if (!link.hiddenSeen) return '';
    if (link.unhidden) return ' · visitor address found via mDNS';
    const why = {
      down: 'the mDNS port is taken by another program',
      silent: 'no multicast DNS reaches this machine',
      'no-answer': 'not in this network',
    }[this.mdns.lastMiss];
    return ` · visitor address (mDNS) not found: ${why}`;
  }

  /** выбранная пара кандидатов: "host 192.168.1.5:53114 ↔ host 192.168.1.7:53000" */
  private describePair(pc: NdcPeerConnection): string {
    try {
      const pair = pc.getSelectedCandidatePair();
      if (!pair) return '';
      return `${pair.local.type} ${pair.local.address}:${pair.local.port} ↔ ${pair.remote.type} ${pair.remote.address}:${pair.remote.port}`;
    } catch {
      return '';
    }
  }

  /** DC посетителя → Channel для движка туннеля. Ответ на запрос уходит через тот же
   *  Channel, на котором запрос пришёл, — так запрос и остаётся на своём соединении */
  private wireChannel(vid: string, s: Session, link: Link, dc: NdcDataChannel): void {
    if (!s.opened) {
      s.opened = true;
      this.cbs.outcome(vid, true, 'connected', this.describePair(link.pc) + this.hiddenNote(link), s.sameIp);
    }
    // у добавленных соединений свой ярлык: закрытие одного не трогает запросы соседних
    const label = link.k ? `p2p:${vid}#${link.k}` : `p2p:${vid}`;
    const chan: Channel = {
      relay: false,
      ctrl: (m) => {
        const text = JSON.stringify(m);
        this.bytesOut += Buffer.byteLength(text);
        try {
          dc.sendMessage(text);
        } catch {
          /* dc закрылся — SW посетителя уйдёт в fallback */
        }
      },
      frame: (kind, rid, payload) => {
        try {
          if (dc.bufferedAmount() > DC_BACKLOG_LIMIT) return false;
          for (let off = 0; off < payload.length; off += DC_FRAME_MAX) {
            const slice = payload.subarray(off, Math.min(off + DC_FRAME_MAX, payload.length));
            this.bytesOut += slice.length;
            dc.sendMessageBinary(encodeFrame(kind, rid, slice));
          }
          return true;
        } catch {
          return false;
        }
      },
      ready: () => {
        try {
          return dc.bufferedAmount() <= DC_BACKLOG_LIMIT / 2;
        } catch {
          return false;
        }
      },
      raw: (buf) => {
        try {
          if (dc.bufferedAmount() > DC_BACKLOG_LIMIT) return false;
          this.bytesOut += buf.length;
          dc.sendMessageBinary(buf);
          return true;
        } catch {
          return false;
        }
      },
      close: () => {
        try {
          dc.close();
        } catch {
          /* ignore */
        }
      },
      label: () => label,
    };
    link.chan = chan;
    // ready() == «буфер не больше половины» — тот же порог, что и у события
    try {
      if (typeof dc.setBufferedAmountLowThreshold === 'function' && typeof dc.onBufferedAmountLow === 'function') {
        dc.setBufferedAmountLowThreshold(DC_BACKLOG_LIMIT / 2);
        dc.onBufferedAmountLow(() => {
          this.cbs.drained(chan);
          for (const st of s.stripes.values()) st.flush();
        });
      }
    } catch {
      /* без события остаётся опрос таймером */
    }
    dc.onMessage((msg) => {
      if (typeof msg === 'string') {
        this.bytesIn += Buffer.byteLength(msg);
        const parsed = parseControl(msg);
        if (!parsed) return;
        if (parsed.t === 'ack') {
          s.stripes.get(parsed.rid)?.ack(parsed);
          return;
        }
        // гость отказался от ответа: кадры раскладки ему больше не нужны
        if (parsed.t === 'abort' || parsed.t === 'close') s.stripes.get(parsed.rid)?.forget();
        if (parsed.t === 'req') {
          this.reqs += 1;
          this.cbs.control(parsed, this.responseChannel(vid, s, parsed, chan, link.k));
          return;
        }
        this.cbs.control(parsed, chan);
        return;
      }
      const buf = toBuf(msg as Buffer);
      this.bytesIn += buf.length;
      const f = decodeFrame(buf);
      if (f) this.cbs.frame(f.kind, f.rid, f.payload);
    });
    dc.onClosed(() => {
      link.dcs.delete(dc);
      if (link.chan === chan) link.chan = undefined;
      this.cbs.channelClosed(chan.label());
      // раскладка: кадры этого соединения уходят по остальным; соединений не осталось —
      // её ответы для движка кончены
      for (const st of [...s.stripes.values()]) st.memberGone(link.k);
      if (s.stripes.size > 0 && this.members(s).length === 0) this.failStripes(s);
      this.cbs.stats();
    });
    this.cbs.stats();
  }
}
