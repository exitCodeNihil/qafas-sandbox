import type { PreviewInfo } from "./types";

/** `url` alone answers 401: the first request must carry the token. */
export function previewLink(p: Pick<PreviewInfo, "url" | "token">): string {
  return `${p.url}?sbx_preview=${encodeURIComponent(p.token)}`;
}
