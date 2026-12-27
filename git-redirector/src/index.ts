/**
 * Welcome to Cloudflare Workers! This is your first worker.
 *
 * - Run `wrangler dev src/index.ts` in your terminal to start a development server
 * - Open a browser tab at http://localhost:8787/ to see your worker in action
 * - Run `wrangler publish src/index.ts --name my-worker` to publish your worker
 *
 * Learn more at https://developers.cloudflare.com/workers/
 */

export interface Env {}

const REPO_NAME_REGEX = /^[A-Za-z0-9._-]+$/;
const SAFE_BRANCH_REGEX = /^[A-Za-z0-9._\/-]+$/;
const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

function isValidSegment(seg: string): boolean {
  return Boolean(seg) && seg !== "." && seg !== ".." && !seg.includes("\\");
}

function redirectResponse(location: string, status: number): Response {
  return new Response(null, {
    status,
    headers: {
      Location: location,
      ...SECURITY_HEADERS,
    },
  });
}

export default {
  async fetch(
    request: Request,
    _env: Env,
    _ctx: ExecutionContext
  ): Promise<Response> {
    const base = "https://github.com/ezegatica/";
    const statusCode = 301;
    const url = new URL(request.url);
    const { pathname, searchParams } = url;
    const segments = pathname.split("/").filter(Boolean);
    const repo = segments[0];

    if (!repo || !isValidSegment(repo) || !REPO_NAME_REGEX.test(repo)) {
      return redirectResponse("https://github.com/ezegatica", statusCode);
    }

    const rawBranch = (searchParams.get("branch") || "main").trim();
    const safeBranch =
      rawBranch.length <= 128 &&
      SAFE_BRANCH_REGEX.test(rawBranch) &&
      !rawBranch.startsWith("-") &&
      !rawBranch.includes("..") &&
      rawBranch.split("/").every(isValidSegment)
        ? rawBranch.split("/").map(encodeURIComponent).join("/")
        : "main";

    const restSegments = segments.slice(1);
    if (restSegments.some((seg) => !isValidSegment(seg))) {
      return new Response("Invalid path", { status: 400, headers: SECURITY_HEADERS });
    }

    const destination =
      restSegments.length > 0
        ? `${base}${encodeURIComponent(repo)}/blob/${safeBranch}/${restSegments.map(encodeURIComponent).join("/")}`
        : `${base}${encodeURIComponent(repo)}`;

    const parsedDest = new URL(destination);
    if (
      parsedDest.origin !== "https://github.com" ||
      !parsedDest.pathname.startsWith("/ezegatica/")
    ) {
      return new Response("Invalid destination", { status: 400, headers: SECURITY_HEADERS });
    }

    return redirectResponse(parsedDest.toString(), statusCode);
  },
};
