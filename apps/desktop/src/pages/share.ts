import type { ComponentType, ReactNode } from "react";
import type { LucideProps } from "lucide-react";
import type { PowerPhase } from "../components/PowerButton";

/**
 * One way of sharing this computer's internet, as Home shows it: its tab,
 * the big button's state and action, a status line, and the card of its own
 * settings beside the internet card.
 */
export interface ShareMode {
  id: "wifi" | "usb" | "cable";
  label: string;
  /** Who it is for, in a few words under the label in the tabs. */
  hint: string;
  icon: ComponentType<LucideProps>;
  phase: PowerPhase;
  /** On, or getting there: marked in the mode switch. */
  active: boolean;
  /** What the big button does now; none while it cannot do anything. */
  action: { label: string; hint?: string; run: () => void } | null;
  /** One line beside the button. */
  status: string;
  /** More about it: what to do next, a problem. */
  detail?: ReactNode;
  /** Small links under the detail. */
  links?: ReactNode;
  /** Opens its settings, where it has any to open now. */
  settings?: () => void;
  /** Its card on Home, left of the internet card. */
  card?: ReactNode;
  /** Dialogs it may open. */
  overlay?: ReactNode;
}
