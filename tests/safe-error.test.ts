import { describe, it, expect } from 'vitest';
import { z } from 'zod';
import {
  createSafeError,
  toSafeError,
  formatSafeError,
  ToolError,
  validationErrorToSafeError,
  wrapError
} from '../src/utils/safe-error.js';

describe('createSafeError', () => {
  it('should create error with code and message', () => {
    const error = createSafeError('SCOPE_VIOLATION', 'test_tool');
    expect(error.code).toBe('SCOPE_VIOLATION');
    expect(error.message).toContain('authorized scope');
    expect(error.tool).toBe('test_tool');
  });

  it('should include sanitized details', () => {
    const error = createSafeError('INVALID_INPUT', 'test_tool', 'Bad parameter');
    expect(error.message).toContain('Bad parameter');
  });

  it('should include details in message', () => {
    const error = createSafeError('COMMAND_FAILED', 'test_tool', 'Process exited with code 1');
    expect(error.message).toContain('Process exited');
    expect(error.code).toBe('COMMAND_FAILED');
  });
});

describe('toSafeError', () => {
  it('should convert Error to SafeError', () => {
    const error = new Error('Connection timeout');
    const safe = toSafeError(error, 'http_client');

    expect(safe.code).toBe('TIMEOUT');
    expect(safe.tool).toBe('http_client');
  });

  it('should detect security errors', () => {
    const error = new Error('Security violation detected');
    error.name = 'SecurityError';
    const safe = toSafeError(error);

    expect(safe.code).toBe('SECURITY_ERROR');
  });

  it('should detect network errors', () => {
    const error = new Error('ENOTFOUND: DNS lookup failed');
    const safe = toSafeError(error);

    expect(safe.code).toBe('NETWORK_ERROR');
  });

  it('should detect scope violations', () => {
    const error = new Error('Target not in scope');
    const safe = toSafeError(error);

    expect(safe.code).toBe('SCOPE_VIOLATION');
  });

  it('should handle unknown errors', () => {
    const safe = toSafeError('not an error object');
    expect(safe.code).toBe('INTERNAL_ERROR');
  });

  it('should report a schema error from inside a tool as internal, without its paths', () => {
    const result = z.object({ timeout: z.record(z.string(), z.number()) })
      .safeParse({ timeout: { 'sk-SECRET123': 'x' } });
    if (result.success) throw new Error('expected the input to be rejected');

    const safe = toSafeError(result.error, 'some_tool');

    expect(safe.code).toBe('INTERNAL_ERROR');
    expect(safe.message).not.toContain('sk-SECRET123');
    expect(safe.message).not.toContain('timeout');
  });

  it('should sanitize IP addresses in messages', () => {
    const error = new Error('Connection refused to 192.168.1.100:8080');
    const safe = toSafeError(error);

    expect(safe.message).toContain('[ip]');
    expect(safe.message).toContain('[port]');
    expect(safe.message).not.toContain('192.168.1.100');
  });

  it('should truncate long messages', () => {
    const longMessage = 'x'.repeat(500);
    const error = new Error(longMessage);
    const safe = toSafeError(error);

    expect(safe.message.length).toBeLessThanOrEqual(203); // 200 + '...'
  });

  it('should remove stack traces', () => {
    const error = new Error('Test error');
    error.stack = 'Error: Test error\n    at Object.<anonymous> (/path/to/file.ts:10:5)';
    const safe = toSafeError(error);

    expect(safe.message).not.toContain('Object.<anonymous>');
    expect(safe.message).not.toContain('/path/to/file.ts');
  });
});

describe('validationErrorToSafeError', () => {
  const rejectedBy = (schema: z.ZodType, input: unknown) => {
    const result = schema.safeParse(input);
    if (result.success) throw new Error('expected the input to be rejected');
    return validationErrorToSafeError(result.error, schema, 'test_tool');
  };

  const fieldsLikeOtherErrors = z.object({ timeout: z.number(), scope: z.string(), command: z.string() });

  it.each([
    ['timeout', { timeout: 'x', scope: 's', command: 'c' }],
    ['scope', { timeout: 1, scope: 1, command: 'c' }],
    ['command', { timeout: 1, scope: 's', command: 1 }]
  ])('should be INVALID_INPUT when the bad field is named %s', (field, input) => {
    const safe = rejectedBy(fieldsLikeOtherErrors, input);

    expect(safe.code).toBe('INVALID_INPUT');
    expect(safe.message).toContain(`${field}: `);
    expect(safe.tool).toBe('test_tool');
  });

  it('should name every failing field, nested ones included, without cutting the message', () => {
    const schema = z.object({
      target: z.string(),
      ports: z.array(z.number()),
      findings: z.array(z.object({ severity: z.enum(['low', 'high']) })).optional()
    });
    const safe = rejectedBy(schema, { target: 1, ports: ['80'], findings: [{ severity: 'mid' }] });

    expect(safe.message).toMatch(/^Invalid input provided: /);
    expect(safe.message).toContain('target: ');
    expect(safe.message).toContain('ports.0: ');
    expect(safe.message).toContain('findings.0.severity: ');
    expect(safe.message).not.toContain('...');
  });

  it('should list at most 5 issues and count the rest', () => {
    const safe = rejectedBy(z.object({ items: z.array(z.number()) }), { items: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] });

    expect(safe.message).toContain('items.4: ');
    expect(safe.message).not.toContain('items.5: ');
    expect(safe.message).toMatch(/; and 2 more$/);
  });

  it('should name the whole input when the arguments are missing', () => {
    const safe = rejectedBy(z.object({ target: z.string() }), undefined);

    expect(safe.message).toContain('(input): ');
  });

  describe('should not echo what the caller sent', () => {
    it('in a type mismatch', () => {
      const safe = rejectedBy(z.object({ port: z.number() }), { port: 'secret-token-123' });

      expect(safe.message).not.toContain('secret-token-123');
    });

    it('in record keys, which become [key]', () => {
      const schema = z.object({ headers: z.record(z.string(), z.string()).optional() });
      const safe = rejectedBy(schema, { headers: { 'Authorization: Bearer abc123': 1 } });

      expect(safe.message).toContain('headers.[key]: ');
      expect(safe.message).not.toContain('Bearer');
      expect(safe.message).not.toContain('abc123');
    });

    it('in unrecognized keys, which are only counted', () => {
      const safe = rejectedBy(z.strictObject({ target: z.string() }), { target: 'x', 'sk-SECRET123': 1, other: 2 });

      expect(safe.message).toContain('Unrecognized keys: 2');
      expect(safe.message).not.toContain('sk-SECRET123');
      expect(safe.message).not.toContain('other');
    });

    const issueAt = (path: PropertyKey[]) =>
      new z.ZodError([{ code: 'custom', path, message: 'Bad value', input: undefined }]);

    it.each([
      ['an inherited property name on an object', z.object({ data: z.object({ a: z.string() }) }), ['data', 'constructor']],
      ['a key under a schema it cannot walk', z.object({ data: z.union([z.string(), z.object({})]) }), ['data', 'sk-SECRET123']],
      ['a key under an array index it cannot walk', z.object({ rows: z.array(z.tuple([z.object({})])) }), ['rows', 0, 0, 'sk-SECRET123']]
    ])('in %s', (_case, schema, path) => {
      const safe = validationErrorToSafeError(issueAt(path), schema);

      expect(safe.message).not.toContain('constructor');
      expect(safe.message).not.toContain('sk-SECRET123');
      expect(safe.message).toContain('.[key]: Bad value');
    });
  });
});

describe('formatSafeError', () => {
  it('should format error as JSON', () => {
    const error = createSafeError('RATE_LIMITED', 'ffuf');
    const formatted = formatSafeError(error);

    const parsed = JSON.parse(formatted);
    expect(parsed.success).toBe(false);
    expect(parsed.error.code).toBe('RATE_LIMITED');
  });
});

describe('ToolError', () => {
  it('should create throwable error', () => {
    const error = new ToolError('PERMISSION_DENIED', 'file_access');

    expect(error).toBeInstanceOf(Error);
    expect(error.code).toBe('PERMISSION_DENIED');
    expect(error.tool).toBe('file_access');
    expect(error.name).toBe('ToolError');
  });

  it('should convert to SafeError', () => {
    const error = new ToolError('NOT_FOUND', 'dns_lookup', 'Domain not found');
    const safe = error.toSafeError();

    expect(safe.code).toBe('NOT_FOUND');
    expect(safe.message).toContain('not found');
    expect(safe.tool).toBe('dns_lookup');
  });
});

describe('wrapError', () => {
  it('should pass through successful results', async () => {
    const result = await wrapError(
      async () => 'success',
      'test_tool'
    );
    expect(result).toBe('success');
  });

  it('should convert errors to SafeError', async () => {
    await expect(
      wrapError(
        async () => { throw new Error('Test failure'); },
        'test_tool'
      )
    ).rejects.toMatchObject({
      code: expect.any(String),
      tool: 'test_tool'
    });
  });
});
