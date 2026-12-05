/**
 * Safe error handling to prevent information leakage
 */

import { z } from 'zod';
import { maskSensitive, sanitizeOutput } from './sanitizer.js';

export interface SafeError {
  code: string;
  message: string;
  tool?: string;
}

const ERROR_CODES = {
  SCOPE_VIOLATION: 'SCOPE_VIOLATION',
  RATE_LIMITED: 'RATE_LIMITED',
  INVALID_INPUT: 'INVALID_INPUT',
  NETWORK_ERROR: 'NETWORK_ERROR',
  TIMEOUT: 'TIMEOUT',
  COMMAND_FAILED: 'COMMAND_FAILED',
  NOT_FOUND: 'NOT_FOUND',
  PERMISSION_DENIED: 'PERMISSION_DENIED',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
  TOOL_BLOCKED: 'TOOL_BLOCKED',
  SECURITY_ERROR: 'SECURITY_ERROR'
} as const;

export type ErrorCode = typeof ERROR_CODES[keyof typeof ERROR_CODES];

const ERROR_MESSAGES: Record<ErrorCode, string> = {
  SCOPE_VIOLATION: 'Target is not in the authorized scope',
  RATE_LIMITED: 'Rate limit exceeded, please wait before retrying',
  INVALID_INPUT: 'Invalid input provided',
  NETWORK_ERROR: 'Network request failed',
  TIMEOUT: 'Operation timed out',
  COMMAND_FAILED: 'Command execution failed',
  NOT_FOUND: 'Resource not found',
  PERMISSION_DENIED: 'Permission denied',
  INTERNAL_ERROR: 'An internal error occurred',
  TOOL_BLOCKED: 'This tool is blocked for security reasons',
  SECURITY_ERROR: 'Security policy violation'
};

export function createSafeError(code: ErrorCode, tool?: string, details?: string): SafeError {
  return {
    code,
    message: ERROR_MESSAGES[code] + (details ? `: ${sanitizeErrorDetails(details)}` : ''),
    tool
  };
}

/** Most validation issues listed in one error, so a huge bad input stays a short message. */
const MAX_VALIDATION_ISSUES = 5;

/** Stands in for a path segment the caller chose, such as a record key. */
const REDACTED_KEY = '[key]';

export function toSafeError(error: unknown, tool?: string): SafeError {
  // A tool's own input is checked before the handler runs (see
  // validationErrorToSafeError). A schema error from inside the handler is
  // internal, and its message lists paths that may hold the caller's keys.
  if (error instanceof z.ZodError) {
    return createSafeError('INTERNAL_ERROR', tool);
  }

  if (error instanceof Error) {
    const code = mapErrorToCode(error);
    const safeMessage = sanitizeErrorMessage(error.message);

    return {
      code,
      message: safeMessage,
      tool
    };
  }

  return createSafeError('INTERNAL_ERROR', tool);
}

/**
 * Turns the rejection of a tool's input by its schema into INVALID_INPUT,
 * naming each failing field, so a bad `timeout` is not reported as a TIMEOUT.
 *
 * Nothing the caller chose is echoed: field names come from the schema, keys
 * the caller picked (record keys, anything the schema does not name) become
 * `[key]`, and unrecognized keys are only counted. Each issue is still
 * sanitized and capped.
 */
export function validationErrorToSafeError(
  error: z.ZodError,
  schema: z.ZodType,
  tool?: string
): SafeError {
  const shown = error.issues.slice(0, MAX_VALIDATION_ISSUES).map(issue =>
    sanitizeErrorMessage(`${describeIssuePath(issue.path, schema)}: ${describeIssueMessage(issue)}`)
  );
  const hiddenCount = error.issues.length - shown.length;
  const hiddenSuffix = hiddenCount > 0 ? `; and ${hiddenCount} more` : '';

  return {
    code: 'INVALID_INPUT',
    message: `${ERROR_MESSAGES.INVALID_INPUT}: ${shown.join('; ')}${hiddenSuffix}`,
    tool
  };
}

function describeIssueMessage(issue: z.core.$ZodIssue): string {
  return issue.code === 'unrecognized_keys' ? `Unrecognized keys: ${issue.keys.length}` : issue.message;
}

/** Walks the schema along the path: only segments the schema itself names are shown. */
function describeIssuePath(path: readonly PropertyKey[], schema: z.ZodType): string {
  const segments: string[] = [];
  let current: z.core.$ZodType | undefined = schema;

  for (const segment of path) {
    current = unwrapSchema(current);
    if (current instanceof z.ZodObject && typeof segment === 'string' && Object.hasOwn(current.shape, segment)) {
      segments.push(segment);
      current = current.shape[segment];
    } else if (current instanceof z.ZodArray && typeof segment === 'number') {
      segments.push(String(segment));
      current = current.element;
    } else if (current instanceof z.ZodRecord) {
      segments.push(REDACTED_KEY);
      current = current.valueType;
    } else {
      segments.push(typeof segment === 'number' ? String(segment) : REDACTED_KEY);
      current = undefined;
    }
  }

  return segments.join('.') || '(input)';
}

function unwrapSchema(schema: z.core.$ZodType | undefined): z.core.$ZodType | undefined {
  let current = schema;
  while (
    current instanceof z.ZodOptional ||
    current instanceof z.ZodNullable ||
    current instanceof z.ZodDefault ||
    current instanceof z.ZodPrefault
  ) {
    current = current.unwrap();
  }
  return current;
}

function mapErrorToCode(error: Error): ErrorCode {
  const message = error.message.toLowerCase();
  const name = error.name.toLowerCase();

  if (name === 'securityerror' || message.includes('security')) {
    return 'SECURITY_ERROR';
  }

  if (message.includes('scope') || message.includes('not in scope')) {
    return 'SCOPE_VIOLATION';
  }

  if (message.includes('rate limit') || message.includes('too many requests')) {
    return 'RATE_LIMITED';
  }

  if (message.includes('timeout') || message.includes('timed out') || name === 'aborterror') {
    return 'TIMEOUT';
  }

  if (message.includes('enotfound') || message.includes('network') ||
      message.includes('fetch failed') || message.includes('econnrefused')) {
    return 'NETWORK_ERROR';
  }

  if (message.includes('not found') || message.includes('404')) {
    return 'NOT_FOUND';
  }

  if (message.includes('permission') || message.includes('access denied') ||
      message.includes('forbidden') || message.includes('403')) {
    return 'PERMISSION_DENIED';
  }

  if (message.includes('invalid') || message.includes('validation')) {
    return 'INVALID_INPUT';
  }

  if (message.includes('command') || message.includes('exec') || message.includes('spawn')) {
    return 'COMMAND_FAILED';
  }

  return 'INTERNAL_ERROR';
}

function sanitizeErrorMessage(message: string): string {
  let safe = message;

  safe = safe.replace(/([a-zA-Z]:)?[\/\\][\w\-. \/\\]+/g, '[path]');

  safe = safe.replace(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/g, '[ip]');

  safe = safe.replace(/:\d+\b/g, ':[port]');

  safe = safe.replace(/at\s+[\w.]+\s+\([^)]+\)/g, '');
  safe = safe.replace(/at\s+[^\n]+/g, '');

  safe = safe.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g, '[email]');

  if (safe.length > 200) {
    safe = safe.slice(0, 200) + '...';
  }

  return safe.trim() || 'An error occurred';
}

function sanitizeErrorDetails(details: string): string {
  return sanitizeErrorMessage(details);
}

export function wrapError<T>(
  fn: () => Promise<T>,
  tool: string
): Promise<T> {
  return fn().catch(error => {
    throw toSafeError(error, tool);
  });
}

export function formatSafeError(error: SafeError): string {
  return JSON.stringify({
    success: false,
    error: {
      code: error.code,
      message: error.message
    }
  }, null, 2);
}

export class ToolError extends Error {
  code: ErrorCode;
  tool?: string;

  constructor(code: ErrorCode, tool?: string, details?: string) {
    const safe = createSafeError(code, tool, details);
    super(safe.message);
    this.name = 'ToolError';
    this.code = code;
    this.tool = tool;
  }

  toSafeError(): SafeError {
    return {
      code: this.code,
      message: this.message,
      tool: this.tool
    };
  }
}
