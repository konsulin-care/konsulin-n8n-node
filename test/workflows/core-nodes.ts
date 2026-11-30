/**
 * The two core n8n nodes the examples may use, reduced to the behaviour
 * the examples rely on: No Operation passes items through; Edit Fields
 * (Set, v3.4, manual mapping) sets top-level fields of the types it
 * declares, with or without the other input fields. Anything outside that
 * subset throws, so an example can never drift into untested behaviour.
 */
import { isDeepStrictEqual } from 'node:util';

import type { INode, INodeExecutionData, IDataObject } from 'n8n-workflow';

/** Evaluates a parameter value for one item. */
export type Evaluate = (value: unknown, itemIndex: number) => unknown;

/** The output of No Operation: the input items, paired one to one. */
export function runNoOp(input: INodeExecutionData[]): INodeExecutionData[] {
  return input.map((item, index) => ({ json: item.json, pairedItem: { item: index } }));
}

/** One manual-mapping assignment of the Set node. */
interface Assignment {
  readonly name: string;
  readonly value: unknown;
  readonly type: string;
}

const TYPE_CHECKS: Readonly<Record<string, (value: unknown) => boolean>> = {
  string: (value) => typeof value === 'string',
  number: (value) => typeof value === 'number',
  boolean: (value) => typeof value === 'boolean',
  array: (value) => Array.isArray(value),
  object: (value) => typeof value === 'object' && value !== null && !Array.isArray(value),
};

/** A JSON object; `assignments` is read by name, everything else as unknown. */
interface Members {
  readonly assignments?: unknown;
  readonly [member: string]: unknown;
}

function isRecord(value: unknown): value is Members {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The assignments of a Set node, checked against the supported subset. */
function assignmentsOf(node: INode): readonly Assignment[] {
  const { mode, options, includeOtherFields, assignments } = node.parameters;
  const supported =
    node.typeVersion === 3.4 &&
    mode === 'manual' &&
    isDeepStrictEqual(options, {}) &&
    typeof includeOtherFields === 'boolean' &&
    isRecord(assignments) &&
    Array.isArray(assignments.assignments);
  if (!supported) throw new Error(`${node.name}: Set parameters outside the supported subset`);
  return (assignments.assignments as unknown[]).map((entry) => {
    if (
      !isRecord(entry) ||
      typeof entry['name'] !== 'string' ||
      typeof entry['type'] !== 'string'
    ) {
      throw new Error(`${node.name}: malformed assignment`);
    }
    if (entry['name'].includes('.') || !Object.hasOwn(TYPE_CHECKS, entry['type'])) {
      throw new Error(`${node.name}: unsupported assignment ${entry['name']}`);
    }
    return { name: entry['name'], value: entry['value'], type: entry['type'] };
  });
}

/** The output of Edit Fields (Set) for `input` (see the module comment). */
export function runSet(
  node: INode,
  input: INodeExecutionData[],
  evaluate: Evaluate,
): INodeExecutionData[] {
  const assignments = assignmentsOf(node);
  const keepOthers = node.parameters['includeOtherFields'] === true;
  return input.map((item, index) => {
    const json: IDataObject = keepOthers ? structuredClone(item.json) : {};
    for (const { name, value, type } of assignments) {
      const resolved = evaluate(value, index);
      if (TYPE_CHECKS[type]?.(resolved) !== true) {
        throw new Error(`${node.name}: ${name} is not of type ${type}`);
      }
      json[name] = resolved as IDataObject[string];
    }
    return { json, pairedItem: { item: index } };
  });
}
