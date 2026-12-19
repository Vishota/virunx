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
// Flow control: credit-окна — механизм шейпера релея, в p2p их нет. Здесь
// backpressure по SCTP-буферу канала (bufferedAmount): frame() возвращает false,
// туннель ставит локальный ответ на паузу до ready(). Возобновление — по событию
// библиотеки «буфер опустел до порога» (drained); таймер движка остаётся
// страховкой на случай, когда события нет.

import { createRequire } from 'node:module';
import {
  type ControlMsg,
  type SignalCloseMsg,
  type SignalMsg,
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
  ready(): boolean;
  close(): void;
  label(): string;
}

export interface P2pCallbacks {
  /** signaling blob клиент → релей → посетитель */
  signal(vid: string, data: string): void;
  /** DC закрылся — label вида `p2p:<vid>` */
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
    let blob: { type?: string; sdp?: string; sdpType?: string; candidate?: string; mid?: string; k?: number };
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
      const session: Session = s ?? { links: new Map(), opened: false, sameIp: false };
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
      close: () => {
        try {
          dc.close();
        } catch {
          /* ignore */
        }
      },
      label: () => label,
    };
    // ready() == «буфер не больше половины» — тот же порог, что и у события
    try {
      if (typeof dc.setBufferedAmountLowThreshold === 'function' && typeof dc.onBufferedAmountLow === 'function') {
        dc.setBufferedAmountLowThreshold(DC_BACKLOG_LIMIT / 2);
        dc.onBufferedAmountLow(() => this.cbs.drained(chan));
      }
    } catch {
      /* без события остаётся опрос таймером */
    }
    dc.onMessage((msg) => {
      if (typeof msg === 'string') {
        this.bytesIn += Buffer.byteLength(msg);
        const parsed = parseControl(msg);
        if (!parsed) return;
        if (parsed.t === 'req') this.reqs += 1;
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
      this.cbs.channelClosed(chan.label());
      this.cbs.stats();
    });
    this.cbs.stats();
  }
}
