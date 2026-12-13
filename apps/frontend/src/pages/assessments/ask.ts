import { createContext } from 'react';

// Flows can display an API before the user picks one and puts its reference in the URL.
export type ImplicitFlowApi = { runId: string; apiRef: string };
export const SetImplicitFlowApi = createContext<(api: ImplicitFlowApi | null) => void>(() => {});

// Opens the SADE AI chat about one API from anywhere on screen (the Flows detail panel's Ask button).
export const ASK_EVENT = 'sade-ask';

export function askSadeAi(apiRef: string) {
  window.dispatchEvent(new CustomEvent<{ apiRef: string }>(ASK_EVENT, { detail: { apiRef } }));
}
