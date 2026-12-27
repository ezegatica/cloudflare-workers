/**
 * Welcome to Cloudflare Workers! This is your first worker.
 *
 * - Run `npm run dev` in your terminal to start a development server
 * - Open a browser tab at http://localhost:8787/ to see your worker in action
 * - Run `npm run deploy` to publish your worker
 *
 * Bind resources to your worker in `wrangler.toml`. After adding bindings, a type definition for the
 * `Env` object can be regenerated with `npm run cf-typegen`.
 *
 * Learn more at https://developers.cloudflare.com/workers/
 */

import { fetchTweet } from "./react-tweet";

const TWEET_ID_REGEX = /^[0-9]{1,40}$/;
const SECURITY_HEADERS: Record<string, string> = {
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "DENY",
	"Referrer-Policy": "strict-origin-when-cross-origin",
};

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"Content-Type": "application/json; charset=utf-8",
			...SECURITY_HEADERS,
		},
	});
}

function isSafeTwitterVideoUrl(raw: string): boolean {
	try {
		const parsed = new URL(raw);
		return (
			parsed.protocol === "https:" &&
			(parsed.hostname === "twimg.com" || parsed.hostname.endsWith(".twimg.com"))
		);
	} catch {
		return false;
	}
}

export default {
	async fetch(request, env, ctx): Promise<Response> {
		const url = new URL(request.url);
		const path = url.pathname.split("/");
		const tweetId = path[3];
		const useApi = url.searchParams.get('api');
		const useUrl = url.searchParams.get('url');

		if (!tweetId || !TWEET_ID_REGEX.test(tweetId)) {
			return jsonResponse({ error: "Invalid or missing tweet id" }, 400);
		}

		let tweet;
		try {
			const promise = fetchTweet(tweetId, {
				headers: {
					"User-Agent": "PostmanRuntime/7.37.3",
					Accept: "*/*",
					"Accept-Encoding": "gzip, deflate, br",
					Connection: "keep-alive",
					"cache-control": "no-cache"
				},
			});

			ctx.waitUntil(promise);
			tweet = await promise;
		} catch {
			return jsonResponse({ error: "Failed to fetch tweet" }, 502);
		}

		let bitrate = 0;
		let hq_video_url: string | null = null;

		if (useApi && useApi === 'true') {
			return jsonResponse(tweet);
		}

		if ('tombstone' in tweet && tweet.tombstone) {
			return jsonResponse({ tweetId, tombstone: true, error: "Tombstone tweet" }, 400);
		}

		if ('notFound' in tweet && tweet.notFound) {
			return jsonResponse({ tweetId, notFound: true, error: "Tweet not found" }, 404);
		}

		if ('data' in tweet && tweet.data.mediaDetails && tweet.data.mediaDetails[0] && tweet.data.mediaDetails[0].type === "video") {
			try {
				for (let j = 0; j < tweet.data.mediaDetails[0].video_info.variants.length; j++) {
					const video = tweet.data.mediaDetails[0].video_info.variants[j];
					if (video.bitrate && typeof video.url === 'string' && isSafeTwitterVideoUrl(video.url)) {
						if (video.bitrate > bitrate) {
							bitrate = video.bitrate;
							hq_video_url = video.url;
						}
					}
				}

				if (hq_video_url === null) {
					return jsonResponse({ error: "No video found" }, 400);
				}

				if (useUrl && useUrl === 'true') {
					return jsonResponse({ url: hq_video_url });
				}
				return new Response(null, {
					status: 307,
					headers: {
						Location: hq_video_url,
						...SECURITY_HEADERS,
					},
				});

			} catch {
				return jsonResponse({ error: "Tweet is not a video" }, 400);
			}
		}
		return jsonResponse({ tweetId, notFound: true, error: "Tweet not found" }, 404);
	},
} satisfies ExportedHandler<Env>;
