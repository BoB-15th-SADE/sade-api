// Opens the SADE AI chat about one API from anywhere on screen (the Flows detail panel's Ask button).
export const ASK_EVENT = 'sade-ask';

export function askSadeAi(apiRef: string) {
  window.dispatchEvent(new CustomEvent<{ apiRef: string }>(ASK_EVENT, { detail: { apiRef } }));
}
