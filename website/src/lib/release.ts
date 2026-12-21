import { execFileSync } from "node:child_process";

/** Matches strict stable semver release tags enforced by `.github/workflows/release.yml`. */
const RELEASE_TAG_RE = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

interface Semver {
  tag: string;
  major: number;
  minor: number;
  patch: number;
}

function parseReleaseTag(tag: string): Semver | null {
  const trimmed = tag.trim();
  const match = RELEASE_TAG_RE.exec(trimmed);
  if (!match) return null;
  return {
    tag: trimmed,
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

/** Picks the highest stable semver release tag (`vMAJOR.MINOR.PATCH`) from a list of tags. */
export function pickLatestReleaseTag(tags: Iterable<string>): string | null {
  let latest: Semver | null = null;
  for (const raw of tags) {
    const parsed = parseReleaseTag(raw);
    if (!parsed) continue;
    if (
      !latest ||
      parsed.major > latest.major ||
      (parsed.major === latest.major && parsed.minor > latest.minor) ||
      (parsed.major === latest.major &&
        parsed.minor === latest.minor &&
        parsed.patch > latest.patch)
    ) {
      latest = parsed;
    }
  }
  return latest?.tag ?? null;
}

/** Extracts tag names from `git ls-remote --tags --refs` output. */
export function parseLsRemoteTags(output: string): string[] {
  const tags: string[] = [];
  for (const line of output.split(/\r?\n/)) {
    const ref = line.split("\t")[1]?.trim();
    if (ref?.startsWith("refs/tags/")) {
      tags.push(ref.slice("refs/tags/".length));
    }
  }
  return tags;
}

function runGit(args: string[], cwd: string, timeoutMs = 5000): string | null {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "ignore"],
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
  } catch {
    return null;
  }
}

export interface ReleaseTagOptions {
  cwd?: string;
  repoUrl?: string;
}

/**
 * Resolves the most recent stable release tag (`vMAJOR.MINOR.PATCH`) at build time.
 *
 * Resolution order:
 * 1. `ALCATRAZ_RELEASE_TAG` environment variable (if valid stable semver)
 * 2. Local git tags (`git tag --list v*`) — fast and offline
 * 3. Remote git tags (`git ls-remote --tags --refs`) — fallback for shallow CI/preview clones
 */
export function getLatestReleaseTag(options: ReleaseTagOptions = {}): string | null {
  const envTag = process.env.ALCATRAZ_RELEASE_TAG;
  if (envTag) {
    const parsed = parseReleaseTag(envTag);
    if (parsed) return parsed.tag;
  }

  const cwd = options.cwd ?? process.cwd();

  const localOutput = runGit(["tag", "--list", "v*"], cwd);
  if (localOutput) {
    const localTag = pickLatestReleaseTag(localOutput.split(/\r?\n/));
    if (localTag) return localTag;
  }

  const remotes: string[] = ["origin"];
  if (options.repoUrl) {
    const normalized = options.repoUrl.replace(/\/+$/, "");
    remotes.push(normalized.endsWith(".git") ? normalized : `${normalized}.git`);
  }

  for (const remote of remotes) {
    const remoteOutput = runGit(
      ["ls-remote", "--tags", "--refs", remote, "refs/tags/v*"],
      cwd,
    );
    if (!remoteOutput) continue;
    const remoteTag = pickLatestReleaseTag(parseLsRemoteTags(remoteOutput));
    if (remoteTag) return remoteTag;
  }

  return null;
}
