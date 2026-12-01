// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vishota — https://run.vishota.com · license text and the attribution term: LICENSE
/** что посоветовать владельцу, когда посетитель из той же сети не подключился напрямую.
 *
 *  Совет о сети — только для причин из сети: таймаут, отказ ICE, канал не создан.
 *  Канал, не успевший открыться потому, что посетитель ушёл (visitor-left), страница
 *  закрылась молча (no-report) или туннель останавливается (shutdown), сеть не
 *  объясняет. Ревью 30.11 (карточка 149): владелец читал «роутер разделяет
 *  устройства» о соединении, которое прямым было.
 *
 *  detail — строка исхода клиента: чем кончился поиск скрытого адреса (mDNS).
 *  os и nodePath — для команды файрвола (только Windows). */

const NETWORK_REASON = /^(timeout|ice-failed|no-channel)\b/;

export function sameNetworkHint(reason: string, detail: string, os: string, nodePath: string): string[] {
  if (!NETWORK_REASON.test(reason)) return [];
  // браузер прячет адрес посетителя за mDNS-именем; клиент ищет его сам и сам
  // начинает обмен (UD-058) — по этому признаку причины различаются
  if (/found via mDNS/.test(detail)) {
    return [
      '! the visitor is in this network and their address was found, but no direct path exists:',
      '  the router separates the devices — "AP/client isolation", a guest network or different subnets.',
    ];
  }
  const out = ["! the visitor shares this machine's public address, but no direct path was found."];
  if (/port is taken/.test(detail)) {
    out.push('    The mDNS port (UDP 5353) is taken by another program on this machine, so their address could not be asked for.');
  } else if (/no multicast DNS/.test(detail)) {
    out.push(
      '    Either they are not in this network, or no multicast DNS (UDP 5353) has reached this machine since the tunnel started — the router may cut multicast (guest or isolated Wi-Fi).'
    );
  } else if (/\(mDNS\) not found/.test(detail)) {
    out.push(
      '    Their address in this network was not found: they are behind the same public address but in another network (guest Wi-Fi, another router), or their browser did not answer.'
    );
  }
  if (os === 'win32') {
    out.push(
      '    If they are in this network: the firewall may drop incoming UDP for the program that runs this tunnel (node.exe here; another program gets a rule of its own).'
    );
    out.push('    To allow it (PowerShell as administrator; with nvm-windows — again after a node version switch):');
    out.push(
      `      New-NetFirewallRule -DisplayName "virunx (node.exe)" -Direction Inbound -Action Allow -Program "${nodePath}" -Protocol UDP -Profile Private,Domain`
    );
  } else {
    out.push('    allow incoming UDP for node in this machine\'s firewall, or check "AP/client isolation" on the router');
  }
  return out;
}
