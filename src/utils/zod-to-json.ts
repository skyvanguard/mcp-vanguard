import { z } from 'zod';

/**
 * Converts a tool's input schema into the JSON Schema that MCP clients see.
 *
 * Uses zod's own converter in input mode, so fields with a default are not
 * required. Types JSON Schema cannot express become `{}` instead of throwing,
 * so one odd schema cannot break the whole tool list. The `$schema` key is
 * dropped so clients get a plain object schema.
 */
export function zodToJsonSchema(zodSchema: z.ZodType): Record<string, unknown> {
  const jsonSchema = z.toJSONSchema(zodSchema, { io: 'input', unrepresentable: 'any' });
  return Object.fromEntries(Object.entries(jsonSchema).filter(([key]) => key !== '$schema'));
}
