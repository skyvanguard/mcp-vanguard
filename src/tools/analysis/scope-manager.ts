import { z } from 'zod';
import { setScope, getScope, isInScope } from '../../config.js';
import { describeIgnoredRules, partitionScopeRules } from '../../utils/scope-match.js';

export const scopeManagerSchema = z.object({
  action: z.enum(['set', 'add', 'remove', 'list', 'check']).describe('Scope management action'),
  targets: z.array(z.string()).optional().describe('Targets to set/add/remove'),
  check: z.string().optional().describe('Target to check if in scope'),
});

export type ScopeManagerInput = z.infer<typeof scopeManagerSchema>;

export async function scopeManager(input: ScopeManagerInput): Promise<{
  success: boolean;
  action: string;
  scope: string[];
  result?: string;
  inScope?: boolean;
  ignored?: string[];
}> {
  const { action, targets, check } = input;
  let currentScope = getScope();

  switch (action) {
    case 'set': {
      // Unparseable rules would match nothing yet count as a defined scope.
      const { valid, ignored } = partitionScopeRules(targets || []);
      if (ignored.length > 0 && valid.length === 0) {
        return unchangedScope(action, currentScope, ignored);
      }
      setScope(valid);
      return {
        success: true,
        action,
        scope: valid,
        ignored,
        result: `Scope set to ${valid.length} targets.${describeIgnoredRules(ignored)}`
      };
    }

    case 'add':
      if (targets) {
        const { valid, ignored } = partitionScopeRules(targets);
        if (ignored.length > 0 && valid.length === 0) {
          return unchangedScope(action, currentScope, ignored);
        }
        const newScope = [...new Set([...currentScope, ...valid])];
        setScope(newScope);
        return {
          success: true,
          action,
          scope: newScope,
          ignored,
          result: `Added ${valid.length} targets.${describeIgnoredRules(ignored)}`
        };
      }
      return { success: false, action, scope: currentScope, result: 'No targets provided' };

    case 'remove':
      if (targets) {
        // Rules are stored trimmed and lowercased, so compare the same way.
        const toRemove = new Set(targets.map(t => t.trim().toLowerCase()));
        const filtered = currentScope.filter(s => !toRemove.has(s.toLowerCase()));
        setScope(filtered);
        return { success: true, action, scope: filtered, result: `Removed ${currentScope.length - filtered.length} targets` };
      }
      return { success: false, action, scope: currentScope, result: 'No targets provided' };

    case 'list':
      return { success: true, action, scope: currentScope, result: `${currentScope.length} targets in scope` };

    case 'check':
      if (check && currentScope.length === 0) {
        return {
          success: true,
          action,
          scope: currentScope,
          result: 'No scope defined: passive tools accept any target; active tools are disabled until a scope is set',
          inScope: true
        };
      }
      if (check) {
        const inScope = isInScope(check.trim());
        return { success: true, action, scope: currentScope, result: `${check} is ${inScope ? 'IN' : 'OUT OF'} scope`, inScope };
      }
      return { success: false, action, scope: currentScope, result: 'No target to check' };

    default:
      return { success: false, action, scope: currentScope, result: 'Unknown action' };
  }
}

/**
 * Reply for a set/add whose entries were all unusable. The scope is left as
 * it was: clearing it would let passive tools reach any target.
 */
function unchangedScope(action: string, scope: string[], ignored: string[]): {
  success: boolean;
  action: string;
  scope: string[];
  ignored: string[];
  result: string;
} {
  return {
    success: false,
    action,
    scope,
    ignored,
    result: `Scope unchanged: none of the entries is usable.${describeIgnoredRules(ignored)}`
  };
}
