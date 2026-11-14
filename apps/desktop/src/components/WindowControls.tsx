import { Minus, X } from "lucide-react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isWeb } from "../api";

/**
 * Minimize and close for the app's own title bar (Windows and Linux draw
 * none of their own; macOS keeps its traffic lights). The window has one
 * size, which every page is made for, so there is nothing to maximize.
 */
export function WindowControls() {
  if (isWeb) return null;
  const win = getCurrentWindow();
  return (
    <div className="window-controls">
      <button className="window-control" aria-label="Minimize" title="Minimize" onClick={() => void win.minimize()}>
        <Minus size={15} strokeWidth={1.5} />
      </button>
      <button className="window-control window-close" aria-label="Close" title="Close" onClick={() => void win.close()}>
        <X size={16} strokeWidth={1.5} />
      </button>
    </div>
  );
}
