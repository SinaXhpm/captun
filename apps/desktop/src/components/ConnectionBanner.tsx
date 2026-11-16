import { useEffect, useState, type ReactNode } from "react";
import { Info, TriangleAlert, X } from "lucide-react";
import { useServiceCore, useServiceStatus } from "../service";
import type { ConnectionStatus, ServiceStatus } from "../types";

interface Notice {
  /** Which notice, with its words: a new one shows even after an earlier was closed. */
  key: string;
  tone: "warn" | "info";
  alert: boolean;
  body: ReactNode;
  title?: string;
}

/**
 * The notice for how the connection stands, if any: a warning when the service
 * refused the settings or they could not be opened, or an older service had
 * to be stopped or another program answered in its place, and a quiet line
 * about settings that wait for the service. A stopped service by itself is
 * normal (nothing is shared yet) and says nothing.
 */
function noticeOf(connection: ConnectionStatus, status: ServiceStatus | null): Notice | null {
  // The service's own settings file, on a computer where it keeps them.
  if (connection.connected && status?.settings_notice) {
    return {
      key: `service-settings:${status.settings_notice}`,
      tone: "warn",
      alert: true,
      body: (
        <>
          <strong>About the saved settings</strong>
          <span>{status.settings_notice}</span>
        </>
      ),
    };
  }
  if (connection.settings_notice) {
    return {
      key: `settings:${connection.settings_notice}`,
      tone: "warn",
      alert: true,
      body: (
        <>
          <strong>Your saved settings could not be opened</strong>
          <span>{connection.settings_notice}.</span>
          <span className="banner-hint">Captun started with fresh settings and kept the old file as captun.settings.unreadable.</span>
        </>
      ),
    };
  }
  if (connection.connected && connection.config_sync_error) {
    return {
      key: `sync:${connection.config_sync_error}`,
      tone: "warn",
      alert: true,
      body: (
        <>
          <strong>Some saved changes could not be applied</strong>
          <span>{connection.config_sync_error}</span>
          <span className="banner-hint">Fix them and save again.</span>
        </>
      ),
    };
  }
  if (!connection.connected && connection.service_notice) {
    return { key: `service:${connection.service_notice}`, tone: "warn", alert: false, body: <span>{connection.service_notice}</span> };
  }
  if (!connection.connected && connection.config_pending) {
    return {
      key: "pending",
      tone: "info",
      alert: false,
      body: <span>Your changes are saved and take effect when sharing starts.</span>,
      title: connection.error ?? undefined,
    };
  }
  return null;
}

/**
 * The connection's notice, floating over the top of the page so it never
 * pushes the page down. It can be closed; the quiet line closes by itself
 * after a while, as a toast has said the same.
 */
export function ConnectionBanner() {
  const { connection } = useServiceCore();
  const status = useServiceStatus();
  const [closed, setClosed] = useState<string | null>(null);
  const notice = connection ? noticeOf(connection, status) : null;

  useEffect(() => {
    if (!notice || notice.tone !== "info") return;
    const key = notice.key;
    const timer = window.setTimeout(() => setClosed(key), 8000);
    return () => window.clearTimeout(timer);
  }, [notice?.key, notice?.tone]);

  if (!notice || closed === notice.key) return null;
  const Icon = notice.tone === "warn" ? TriangleAlert : Info;
  return (
    <div className={`banner banner-${notice.tone}`} role={notice.alert ? "alert" : "status"} title={notice.title}>
      <Icon size={16} aria-hidden="true" />
      <div className="banner-text">{notice.body}</div>
      <button className="icon-button banner-close" aria-label="Close this notice" title="Close" onClick={() => setClosed(notice.key)}>
        <X size={14} />
      </button>
    </div>
  );
}
