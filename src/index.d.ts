export interface EnvEntry {
  key: string;
  value: string;
  line: number;
  exported: boolean;
  quote: "single" | "double" | "backtick" | null;
  comment: string | null;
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

declare const envCheckKit: {
  parseEnv: typeof parseEnv;
  stringifyEnv: typeof stringifyEnv;
  compareEnv: typeof compareEnv;
  validateEnv: typeof validateEnv;
  findSuspiciousSecrets: typeof findSuspiciousSecrets;
  redactEnv: typeof redactEnv;
};
export default envCheckKit;
