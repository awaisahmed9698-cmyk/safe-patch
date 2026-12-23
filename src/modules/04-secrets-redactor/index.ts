import type { PatchContext, PluginResult, RedactionEntry, RedactionMap, SafePatchPlugin } from "../../core/types.js";

export interface RedactionResult {
  readonly redactedText: string;
  readonly map: RedactionMap;
}

export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const character of value) {
    counts.set(character, (counts.get(character) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function restoreRedactions(text: string, map: RedactionMap): string {
  let restored = text;
  for (let index = map.entries.length - 1; index >= 0; index -= 1) {
    const entry = map.entries[index];
    if (entry === undefined) continue;
    restored = restored.split(entry.placeholder).join(entry.original);
  }
  return restored;
}

export function redactText(input: string): RedactionResult {
  const entries: RedactionEntry[] = [];
  let output = input;

  const placeholder = (kind: string, original: string): string => {
    const existing = entries.find((entry) => entry.original === original);
    if (existing !== undefined) return existing.placeholder;
    const index = entries.length + 1;
    const value = `[REDACTED_${kind}_${index}]`;
    entries.push({ placeholder: value, original, kind });
    return value;
  };

  const replaceMatches = (pattern: RegExp, kind: string): void => {
    output = output.replace(pattern, (matched: string) => placeholder(kind, matched));
  };

  replaceMatches(/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, "PRIVATE_KEY");
  replaceMatches(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "JWT");
  replaceMatches(/\bAKIA[0-9A-Z]{16}\b/g, "AWS_ACCESS_KEY");
  replaceMatches(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "GITHUB_TOKEN");
  replaceMatches(/\bAIza[0-9A-Za-z_-]{35}\b/g, "GEMINI_KEY");
  replaceMatches(/\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b/g, "AI_KEY");
  replaceMatches(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, "STRIPE_KEY");
  replaceMatches(/\b(?:[A-Za-z]:)?(?:[A-Za-z0-9._-]+)@(?:[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, "PII_EMAIL");
  replaceMatches(/\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b/g, "PII_PHONE");
  replaceMatches(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g, "PII_CARD");
  output = output.replace(
    /((?:^|\n)\s*(?:[A-Z][A-Z0-9_]*_(?:KEY|SECRET|TOKEN|PASSWORD)|(?:api[_-]?key|secret|token|password))\s*=\s*)([^\s#]+)/gim,
    (_matched: string, prefix: string, secret: string) => `${prefix}${placeholder("ENV_SECRET", secret)}`,
  );

  for (const match of output.matchAll(/\b[A-Za-z0-9+/=_~-]{24,}\b/g)) {
    const value = match[0];
    if (value === undefined || shannonEntropy(value) < 3.5) continue;
    if (/^(?:[A-Za-z]+|[0-9]+)$/.test(value)) continue;
    const isAlreadyRedacted = entries.some((entry) => entry.placeholder === value);
    if (isAlreadyRedacted) continue;
    const replacement = placeholder("ENTROPY", value);
    output = output.replace(new RegExp(escapeRegExp(value), "g"), replacement);
  }

  return {
    redactedText: output,
    map: { entries: Object.freeze(entries), text: input },
  };
}

export const secretsRedactorPlugin: SafePatchPlugin = {
  id: "04-secrets-redactor",
  name: "04-secrets-redactor",
  async run(context: PatchContext): Promise<PluginResult> {
    const buffer = context.env["SAFE_PATCH_REDACT_BUFFER"] ?? context.data["redactionBuffer"];
    if (typeof buffer !== "string") {
      return { ok: false, error: "RAM redaction buffer is missing" };
    }
    const result = redactText(buffer);
    context.data["redactedText"] = result.redactedText;
    context.data["redactionMap"] = result.map;
    return { ok: true, output: `Redacted ${result.map.entries.length} sensitive value(s) in RAM` };
  },
};
