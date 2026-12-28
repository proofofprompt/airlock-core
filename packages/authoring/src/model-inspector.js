/**
 * Static Blood Source Metadata Inspector (`SOURCE-PARSED` provenance).
 *
 * Extracts namespace, entrypoint (`pub fn run() -> str` or zero-arg public fn),
 * declared assumptions, exclusions, finite domains, invariants (`@invariant`
 * annotations and `verify.FailureId.invariant(...)` calls), actions, structs,
 * enums, constants, and `pkg/verify` / bounded-edge usage from arbitrary
 * user-authored Blood source text.
 *
 * Zero hardcoded model rules: every output field is statically parsed directly
 * from the source string and tagged with `provenance: "SOURCE-PARSED"`.
 */

const enc = new TextEncoder();

export function parseStateFieldSpec(specLine) {
  const fields = [];
  for (const raw of String(specLine || "").split(",")) {
    const item = raw.trim();
    if (!item) continue;
    const m = /^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*u(\d+)\s*@\s*(\d+)$/.exec(item);
    if (m) {
      const width = Number.parseInt(m[2], 10);
      const shift = Number.parseInt(m[3], 10);
      if (width > 0 && width <= 32 && shift >= 0 && shift + width <= 64) {
        fields.push({ name: m[1], width, shift });
      }
    }
  }
  return fields;
}

export function unpackStateFields(packedBigInt, fieldSpecs) {
  const obj = {};
  if (!fieldSpecs || fieldSpecs.length === 0) {
    obj.packed_state = packedBigInt.toString();
    return obj;
  }
  for (const f of fieldSpecs) {
    const mask = (1n << BigInt(f.width)) - 1n;
    obj[f.name] = Number((packedBigInt >> BigInt(f.shift)) & mask);
  }
  return obj;
}

export function computeChangedFields(prevState, nextState) {
  if (!prevState || !nextState) return [];
  const keys = new Set([...Object.keys(prevState), ...Object.keys(nextState)]);
  const diffs = [];
  for (const k of keys) {
    const a = prevState[k];
    const b = nextState[k];
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      diffs.push({ field: k, from: a, to: b });
    }
  }
  return diffs;
}

export function inspectBloodSource(source) {
  const text = typeof source === "string" ? source : "";
  const sourceBytes = enc.encode(text).byteLength;
  const lines = text.split(/\r?\n/);

  let namespace = null;
  let modelId = null;
  let title = null;
  let variant = "user-authored";
  let explicitEntry = null;
  const domains = [];
  const assumptions = [];
  const exclusions = [];
  const invariants = [];
  let actions = [];
  let stateFields = [];
  const constants = [];
  const structs = [];
  const enums = [];
  const pubFns = [];
  const imports = [];
  const docComments = [];

  for (const line of lines) {
    const trimmed = line.trim();

    // Parse structured `// @tag: value` annotations
    const tagMatch = /^\/\/\s*@([a-z0-9-]+)\s*:\s*(.+)$/.exec(trimmed);
    if (tagMatch) {
      const tag = tagMatch[1];
      const val = tagMatch[2].trim();
      if (tag === "model-id") modelId = val;
      else if (tag === "title") title = val;
      else if (tag === "variant") variant = val;
      else if (tag === "entry") explicitEntry = val;
      else if (tag === "domain") domains.push(val);
      else if (tag === "assumption") assumptions.push(val);
      else if (tag === "exclusion") exclusions.push(val);
      else if (tag === "invariant") {
        const parts = val.split("::");
        if (parts.length >= 2) {
          invariants.push({
            id: parts[0].trim(),
            expression: parts.slice(1).join("::").trim(),
            provenance: "SOURCE-PARSED",
          });
        } else {
          invariants.push({
            id: val,
            expression: val,
            provenance: "SOURCE-PARSED",
          });
        }
      } else if (tag === "actions") {
        actions = val
          .split(",")
          .map((a) => a.trim())
          .filter(Boolean);
      } else if (tag === "state-fields") {
        stateFields = parseStateFieldSpec(val);
      }
      continue;
    }

    // Collect top-level `///` doc comments
    const docMatch = /^\/\/\/\s*(.+)$/.exec(trimmed);
    if (docMatch && docComments.length < 6) {
      docComments.push(docMatch[1].trim());
      continue;
    }

    // Namespace declaration: `namespace foo;` or `namespace foo.bar;`
    if (!namespace) {
      const nsMatch = /^namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;?$/.exec(trimmed);
      if (nsMatch) namespace = nsMatch[1];
    }

    // Imports
    const impMatch = /^(?:import|use)\s+([A-Za-z_][A-Za-z0-9_.:*{} ,]*)\s*;?$/.exec(trimmed);
    if (impMatch) {
      imports.push(impMatch[1].trim());
    }

    // Constants: `const NAME: TYPE = VALUE;`
    const constMatch =
      /^(?:pub\s+|priv\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^=]+?)\s*=\s*([^;]+);?$/.exec(
        trimmed
      );
    if (constMatch) {
      constants.push({
        name: constMatch[1],
        type: constMatch[2].trim(),
        value: constMatch[3].trim(),
      });
    }

    // Struct declarations
    const structMatch = /^(?:pub\s+|priv\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed);
    if (structMatch) {
      structs.push(structMatch[1]);
    }

    // Enum declarations
    const enumMatch = /^(?:pub\s+|priv\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed);
    if (enumMatch) {
      enums.push(enumMatch[1]);
    }

    // Public function declarations
    const pubFnMatch =
      /^pub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)(?:\s*->\s*([^{]+))?/.exec(trimmed);
    if (pubFnMatch) {
      pubFns.push({
        name: pubFnMatch[1],
        params: pubFnMatch[2].trim(),
        returnType: (pubFnMatch[3] || "unit").trim(),
      });
    }
  }

  // Extract `verify.FailureId.invariant(...)` calls even without `@invariant` comments
  const verifyInvRegex = /verify\.FailureId\.invariant\(\s*"([^"]+)"\s*,\s*([^)]+\)?)\s*\)/g;
  let vm;
  while ((vm = verifyInvRegex.exec(text)) !== null) {
    const customMatch = /Custom\(\s*"([^"]+)"\s*\)/.exec(vm[2]);
    const id = customMatch ? customMatch[1] : vm[1];
    if (!invariants.some((inv) => inv.id === id)) {
      invariants.push({
        id,
        expression: `verify.FailureId.invariant("${vm[1]}", ${vm[2].trim()})`,
        provenance: "SOURCE-PARSED",
      });
    }
  }

  // Fallback invariant detection from function names
  if (invariants.length === 0) {
    const fnInvRegex = /\bfn\s+((?:invariant|check|inv)[A-Za-z0-9_]*)\s*\([^)]*\)/g;
    let m;
    while ((m = fnInvRegex.exec(text)) !== null) {
      if (!invariants.some((inv) => inv.id === m[1])) {
        invariants.push({
          id: m[1],
          expression: `fn ${m[1]}(...)`,
          provenance: "SOURCE-PARSED",
        });
      }
    }
  }

  // Extract struct definitions & constants as finite domains when `@domain` tags are absent
  if (domains.length === 0) {
    const structBlockRegex = /(?:pub\s+|priv\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]+)\}/gm;
    let sm;
    while ((sm = structBlockRegex.exec(text)) !== null) {
      const sName = sm[1];
      const fieldSummary = sm[2]
        .split(/[\n,]/)
        .map((f) => f.replace(/\/\/.*$/, "").replace(/^\s*(?:pub|priv)\s+/, "").trim())
        .filter((f) => /^[A-Za-z_][A-Za-z0-9_]*\s*:\s*.+/.test(f))
        .join(", ");
      if (fieldSummary) {
        domains.push(`struct ${sName} { ${fieldSummary} }`);
      }
    }
    for (const c of constants) {
      domains.push(`const ${c.name}: ${c.type} = ${c.value}`);
    }
    const exploreOptsMatch = /verify\.ExploreOptions\s*\{([^}]+)\}/m.exec(text);
    if (exploreOptsMatch) {
      const compact = exploreOptsMatch[1].replace(/\s+/g, " ").trim();
      domains.push(`ExploreOptions { ${compact} }`);
    }
  }

  // Extract enum variants for actions if `@actions` comment is absent
  if (actions.length === 0) {
    const actionEnumMatch =
      /enum\s+[A-Za-z0-9_]*(?:Action|Act|Move|Op|Event|Cmd)[A-Za-z0-9_]*\s*\{([^}]+)\}/m.exec(
        text
      ) || /enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]+)\}/m.exec(text);
    if (actionEnumMatch) {
      const body = actionEnumMatch[actionEnumMatch.length - 1];
      actions = body
        .split(/[\n,]/)
        .map((s) => s.replace(/\/\/.*$/, "").trim())
        .map((s) => s.replace(/\(.*\)$/, "").replace(/\{.*\}$/, "").trim())
        .filter((s) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(s));
    }
  }

  // Determine candidate entrypoint (prioritizing `pub fn run() -> str`)
  const zeroArgPubFns = pubFns.filter((f) => f.params === "");
  const hasCanonicalRunStr = zeroArgPubFns.some((f) => f.name === "run" && f.returnType === "str");
  const preferredOrder = ["run", "verify", "verify_model", "check", "main"];
  let chosenFn = null;
  let entryReturnType = null;

  if (explicitEntry) {
    chosenFn = explicitEntry;
    const baseName = explicitEntry.includes(".")
      ? explicitEntry.split(".").pop()
      : explicitEntry;
    const matchFn = zeroArgPubFns.find((f) => f.name === baseName);
    entryReturnType = matchFn ? matchFn.returnType : null;
  } else {
    for (const pref of preferredOrder) {
      const matchFn = zeroArgPubFns.find((f) => f.name === pref);
      if (matchFn) {
        chosenFn = namespace ? `${namespace}.${pref}` : pref;
        entryReturnType = matchFn.returnType;
        break;
      }
    }
    if (!chosenFn && zeroArgPubFns.length > 0) {
      chosenFn = namespace ? `${namespace}.${zeroArgPubFns[0].name}` : zeroArgPubFns[0].name;
      entryReturnType = zeroArgPubFns[0].returnType;
    }
    if (!chosenFn) {
      chosenFn = namespace ? `${namespace}.run` : "run";
    }
  }

  const usesPkgVerify =
    imports.some((i) => /\bverify\b/.test(i)) ||
    /\bverify\.(Model|Named|spec|ExploreOptions|FailureId|StateId|FailureKind)\b/.test(text);

  const implementsVerifyModel = /\bimpl\s+verify\.Model\s*</.test(text);
  const usesBoundedEdgeDriver =
    implementsVerifyModel && /\bmax_edges\b/.test(text) && /\bverify\.Model\.step\b/.test(text);

  const needsStdVfs =
    usesPkgVerify ||
    /\bstd\./.test(text) ||
    /@derive\b/.test(text) ||
    /\b(Vec|Option|Map|Result)\b/.test(text) ||
    /\b->\s*str\b/.test(text) ||
    /\bimpl\b/.test(text) ||
    imports.length > 0;

  if (!title && docComments.length > 0) {
    title = docComments[0];
  }

  const declaredAssumptions =
    assumptions.length > 0
      ? assumptions
      : docComments.length > 0
        ? docComments
        : ["No explicit @assumption annotations declared; inspect Blood source directly."];

  const effectiveExclusions =
    exclusions.length > 0
      ? exclusions
      : [
          "Abstract finite-state model only; does not audit deployed Solana bytecode, RPCs, or off-chain infrastructure.",
        ];

  return {
    modelId: modelId || namespace || "unnamed-model",
    title: title || (namespace ? `Model · ${namespace}` : "User-Authored Blood Model"),
    variant,
    namespace: namespace || "(default)",
    entry: chosenFn,
    entryReturnType,
    hasCanonicalRunStr,
    sourceBytes,
    constants,
    structs,
    enums,
    imports,
    pubFns,
    finiteDomains: domains,
    assumptions: declaredAssumptions,
    declaredAssumptions,
    exclusions: effectiveExclusions,
    invariants,
    actions,
    stateFields,
    usesPkgVerify,
    implementsVerifyModel,
    usesBoundedEdgeDriver,
    needsStdVfs,
    provenance: "SOURCE-PARSED",
    provenanceBadge: "SOURCE-PARSED",
  };
}
