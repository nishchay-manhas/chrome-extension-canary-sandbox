/**
 * Who sent it. `page` covers a web page AND its content scripts (a content script's request is indistinguishable from
 * the page's at this layer). `extension_page` is the extension's own popup/options/tab (chrome-extension://).
 */
export type EventSource = 'page' | 'service_worker' | 'extension_page' | 'sink';

export interface NetEvent {
  id: number;
  /** ms since scan start */
  t: number;
  /** which capture layer saw it: in-browser interception, or the local network sink */
  via: 'route' | 'sink';
  source: EventSource;
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: Buffer;
  resourceType?: string;
  /** true for traffic to our own honey-sites (never counted as a leak) */
  internal: boolean;
}

export interface ActionEvent {
  t: number;
  kind: 'navigate' | 'type' | 'click' | 'wait' | 'warp' | 'note';
  detail: string;
}
