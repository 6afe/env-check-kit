export interface EnvEntry {
  key: string;
  value: string;
  line: number;
  exported: boolean;
  quote: "single" | "double" | "backtick" | null;
  comment: string | null;
  /** Last physical line of the value (differs from `line` for multiline values). */
  endLine: number;
}

export interface EnvComment {
  line: number;
  text: string;
}

export interface EnvParseError {
  line: number;
  message: string;
}

export interface ParsedEnv {
  values: Record<string, string>;
  entries: EnvEntry[];
  comments: EnvComment[];
  duplicates: string[];
  errors: EnvParseError[];
}

export type EnvInput =
  | string
  | ParsedEnv
  | Map<string, string>
  | Record<string, string>;

export declare function parseEnv(text: string): ParsedEnv;

export declare function stringifyEnv(
  values: Record<string, string> | Map<string, string> | EnvEntry[],
): string;

export interface CompareResult {
  missing: string[];
  extra: string[];
  empty: string[];
  ok: boolean;
}

export declare function compareEnv(
  exampleText: EnvInput,
  actualText: EnvInput,
): CompareResult;

export type EnvType =
  | "string" | "number" | "integer" | "boolean" | "url" | "email" | "port"
  | "json" | "list";

export interface EnvRule {
  required?: boolean;
  type?: EnvType;
  pattern?: RegExp | string;
  enum?: Array<string | number | boolean>;
  default?: string | number | boolean;
  /** Numeric bounds (number/integer/port types). */
  min?: number;
  max?: number;
  /** Length bounds on the raw string value. */
  minLength?: number;
  maxLength?: number;
}

export type EnvSchema = Record<string, EnvRule>;

export interface ValidationError {
  name: string;
  message: string;
}

export interface ValidationResult {
  valid: boolean;
  errors: ValidationError[];
  values: Record<string, unknown>;
}

export declare function validateEnv(
  values: EnvInput,
  schema: EnvSchema,
  options?: { allowUnknown?: boolean },
): ValidationResult;

export interface SecretWarning {
  key: string | null;
  line: number;
  reason: string;
  severity: "high" | "medium";
  preview: string;
}

export declare function findSuspiciousSecrets(
  text: string | ParsedEnv,
): SecretWarning[];

export interface RedactOptions {
  mask?: string;
  keep?: string[];
}

export declare function redactEnv(text: string, options?: RedactOptions): string;

export interface EnvDiff {
  added: Array<{ key: string; preview?: string; value?: string }>;
  removed: Array<{ key: string; preview?: string; value?: string }>;
  changed: Array<{
    key: string;
    fromPreview?: string;
    toPreview?: string;
    from?: string;
    to?: string;
  }>;
  unchanged: string[];
  ok: boolean;
  summary: { added: number; removed: number; changed: number; unchanged: number };
}

/** Diff two environments; values masked unless reveal: true. */
export declare function diffEnv(
  left: EnvInput,
  right: EnvInput,
  options?: { reveal?: boolean },
): EnvDiff;

export interface ProductionIssue {
  name: string;
  code: string;
  message: string;
}

export interface ProductionCheck {
  ok: boolean;
  errors: ProductionIssue[];
  warnings: ProductionIssue[];
}

export interface ProductionOptions {
  required?: string[];
  /** Alias of required. */
  requiredInProd?: string[];
  minSecretLength?: number;
  allowHttp?: boolean;
  expectNodeEnv?: string | false;
}

/** Production-readiness guard for deploys. Never echoes values. */
export declare function checkProduction(
  values: EnvInput,
  options?: ProductionOptions,
): ProductionCheck;

export interface MergedEnv {
  values: Record<string, string>;
  overridden: string[];
  sources: Record<string, number>;
}

/** Merge layered .env sources; later sources win. */
export declare function mergeEnv(...sources: EnvInput[]): MergedEnv;

/** Infer a validateEnv schema from an existing .env. */
export declare function inferSchema(
  values: EnvInput,
  options?: { minSecretLength?: number },
): EnvSchema;

export interface ExpandOptions {
  /** External variables to resolve against, e.g. `process.env`. */
  env?: Record<string, string | undefined>;
  /** Prefer `env` over the file when both define a name. */
  preferEnv?: boolean;
}

export interface ExpandResult {
  values: Record<string, string>;
  /** Keys whose value changed through expansion. */
  expanded: string[];
  unresolved: Array<{ key: string; ref: string }>;
  cycles: string[][];
  ok: boolean;
}

/** Expand $VAR, ${VAR}, ${VAR:-default} references. Reports names only. */
export declare function expandEnv(input: EnvInput, options?: ExpandOptions): ExpandResult;

export interface ExampleOptions {
  /** Keys whose value is kept (non-secret settings only). */
  keep?: string[];
  /** Text used instead of an empty value. */
  placeholder?: string;
}

/** Build a .env.example from a .env: values blanked, comments and layout kept. */
export declare function generateExample(text: string, options?: ExampleOptions): string;

declare const raqib: {
  parseEnv: typeof parseEnv;
  stringifyEnv: typeof stringifyEnv;
  compareEnv: typeof compareEnv;
  validateEnv: typeof validateEnv;
  findSuspiciousSecrets: typeof findSuspiciousSecrets;
  redactEnv: typeof redactEnv;
  diffEnv: typeof diffEnv;
  checkProduction: typeof checkProduction;
  mergeEnv: typeof mergeEnv;
  inferSchema: typeof inferSchema;
  expandEnv: typeof expandEnv;
  generateExample: typeof generateExample;
};
export default raqib;
