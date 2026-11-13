import { useMemo } from "react";
import qrcode from "qrcode-generator";
import { Modal } from "./Modal";

// UTF-8, so a network name or password in any script scans right (the
// library's own default keeps only each character's low byte).
qrcode.stringToBytes = (s: string) => Array.from(new TextEncoder().encode(s));

/**
 * The text phones read from a Wi-Fi QR code, the format their cameras know:
 * the network's name and password, with \ ; , : and " escaped.
 */
export function wifiQrText(ssid: string, password: string): string {
  const esc = (v: string) => v.replace(/([\\;,:"])/g, "\\$1");
  return password ? `WIFI:T:WPA;S:${esc(ssid)};P:${esc(password)};;` : `WIFI:T:nopass;S:${esc(ssid)};;`;
}

/** A QR code drawn as squares, dark on white with a quiet border, as scanners like it. */
export function QrCode({ text, size, label }: { text: string; size: number; label: string }) {
  const { cells, path } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    const margin = 4;
    let d = "";
    for (let row = 0; row < n; row++) {
      for (let col = 0; col < n; col++) {
        if (qr.isDark(row, col)) d += `M${col + margin} ${row + margin}h1v1h-1z`;
      }
    }
    return { cells: n + margin * 2, path: d };
  }, [text]);
  return (
    <svg className="qr" viewBox={`0 0 ${cells} ${cells}`} width={size} height={size} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={cells} height={cells} fill="#ffffff" />
      <path d={path} fill="#0a1521" />
    </svg>
  );
}

/** The Wi-Fi to join, as a QR code a phone's camera opens, with its name and password beside it. */
export function WifiQrDialog({ ssid, password, onClose }: { ssid: string; password: string; onClose: () => void }) {
  return (
    <Modal title={`Join “${ssid}”`} onClose={onClose}>
      <div className="qr-join">
        <QrCode text={wifiQrText(ssid, password)} size={208} label={`QR code to join ${ssid}`} />
        <div className="qr-join-text">
          <p>Point a phone's camera at the code to join, with no typing.</p>
          <dl className="facts facts-compact">
            <dt>Network</dt>
            <dd className="mono">{ssid}</dd>
            <dt>Password</dt>
            <dd className="mono">{password || "none"}</dd>
          </dl>
        </div>
      </div>
    </Modal>
  );
}
