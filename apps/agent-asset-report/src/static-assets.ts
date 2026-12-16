import { isIP } from "node:net";

export type StaticAssetKind = "script" | "stylesheet" | "font" | "image";

export const MAX_STATIC_ASSET_REQUESTS = 512;
export const MAX_STATIC_ASSET_BYTES = 32 * 1024 * 1024;

const STATIC_EXTENSIONS: Record<StaticAssetKind, RegExp> = {
	script: /\.[cm]?js$/iu,
	stylesheet: /\.css$/iu,
	font: /\.(?:woff2?|ttf|otf)$/iu,
	image: /\.(?:png|jpe?g|gif|webp|avif|svg|ico)$/iu,
};

/** Accept a browser-requested static URL; the transport verifies DNS before connecting. */
export function staticAssetUrl(href: string, kind: StaticAssetKind, documentOrigin: string): URL | undefined {
	if (href.length > 2048 || href.includes("#")) return undefined;
	const url = URL.parse(href);
	if (!url || (url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) return undefined;
	if (url.origin !== documentOrigin && (url.protocol !== "https:" || url.port || !url.hostname.includes(".") ||
		url.hostname.endsWith(".") || url.hostname.endsWith(".local") || isIP(url.hostname) || url.pathname.includes("%"))) return undefined;
	// Match the path, not the query: CDNs commonly use query parameters to version an asset.
	return STATIC_EXTENSIONS[kind].test(url.pathname) ? url : undefined;
}
