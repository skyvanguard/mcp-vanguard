import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/server.js';
import { auditLogger } from '../src/utils/audit.js';

interface ErrorPayload {
  success: boolean;
  error: { code: string; message: string };
}

describe('tool call input validation through the MCP server', () => {
  let client: Client;

  beforeAll(async () => {
    const server = await createServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    client = new Client({ name: 'validation-test', version: '0.0.0' });
    await client.connect(clientTransport);
  });

  afterAll(async () => {
    await client.close();
  });

  const callExpectingError = async (name: string, args?: Record<string, unknown>): Promise<ErrorPayload> => {
    const result = await client.callTool({ name, arguments: args });
    expect(result.isError).toBe(true);
    const [content] = result.content as Array<{ type: string; text: string }>;
    return JSON.parse(content.text) as ErrorPayload;
  };

  it('should reject a bad field named timeout as INVALID_INPUT, naming each field', async () => {
    const payload = await callExpectingError('vanguard_port_scan', { target: 'example.com', timeout: 'abc', ports: 123 });

    expect(payload.success).toBe(false);
    expect(payload.error.code).toBe('INVALID_INPUT');
    expect(payload.error.message).toContain('timeout: ');
    expect(payload.error.message).toContain('ports: ');
  });

  it('should reject missing arguments as INVALID_INPUT', async () => {
    const payload = await callExpectingError('vanguard_port_scan');

    expect(payload.error.code).toBe('INVALID_INPUT');
    expect(payload.error.message).toContain('(input): ');
  });

  it('should keep a header name the caller sent out of the reply and the audit log', async () => {
    const secretHeader = 'Authorization: Bearer sk-live-abc123';
    auditLogger.clear();

    const payload = await callExpectingError('vanguard_ffuf', {
      url: 'https://example.com/FUZZ',
      headers: { [secretHeader]: 42 }
    });

    expect(payload.error.code).toBe('INVALID_INPUT');
    expect(payload.error.message).toContain('headers.[key]: ');
    expect(payload.error.message).not.toContain('sk-live-abc123');
    expect(auditLogger.exportLog()).not.toContain('sk-live-abc123');
  });
});
