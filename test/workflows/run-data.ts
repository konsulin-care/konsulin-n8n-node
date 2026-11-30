/**
 * The run data of one workflow-level execution, kept the way n8n keeps
 * it (per node: output items and the node they came from), so node
 * parameters are evaluated with n8n-workflow's own expression engine:
 * `$json`, and `$('Konsulin Trigger').item` resolved through paired items.
 */
import { Workflow, createRunExecutionData } from 'n8n-workflow';
import type {
  IExecuteData,
  INode,
  INodeExecutionData,
  INodeType,
  INodeTypes,
  IRunData,
} from 'n8n-workflow';

import type { WorkflowFile } from './workflow-file';

/** Evaluates one node parameter for one item, like `getNodeParameter`. */
export type ParameterReader = (name: string, itemIndex: number, fallback?: unknown) => unknown;

/** A registry serving `types` by name; other types (core nodes) are unknown to n8n-workflow. */
function registryOf(types: Readonly<Record<string, INodeType>>): INodeTypes {
  const lookup = new Map(Object.entries(types));
  // Core node types are unknown on purpose: n8n-workflow then keeps their raw parameters.
  const byName = ((name: string) => lookup.get(name)) as (name: string) => INodeType;
  return { getByName: byName, getByNameAndVersion: byName, getKnownTypes: () => ({}) };
}

/** The run data of one execution of `file`. */
export class WorkflowRunData {
  readonly workflow: Workflow;
  readonly #runData: IRunData = {};
  #executionIndex = 0;

  /**
   * @param file - the workflow (copied; n8n-workflow applies parameter defaults)
   * @param types - the node types n8n-workflow resolves parameters for
   */
  constructor(file: WorkflowFile, types: Readonly<Record<string, INodeType>>) {
    this.workflow = new Workflow({
      id: 'workflow-test',
      name: file.name,
      nodes: structuredClone(file.nodes),
      connections: file.connections,
      active: false,
      nodeTypes: registryOf(types),
      settings: file.settings,
    });
  }

  /** The node as n8n-workflow holds it (defaults applied to our node types). */
  node(name: string): INode {
    const node = this.workflow.getNode(name);
    if (node === null) throw new Error(`no node ${name}`);
    return node;
  }

  /** Records the output of `nodeName`, which ran on the output of `parent`. */
  record(nodeName: string, items: INodeExecutionData[], parent?: string): void {
    this.#runData[nodeName] = [
      {
        startTime: 0,
        executionTime: 0,
        executionIndex: this.#executionIndex++,
        source: parent === undefined ? [] : [{ previousNode: parent }],
        data: { main: [items] },
      },
    ];
  }

  /** Evaluates `value` for item `itemIndex` of `input`, the input of `node` from `parent`. */
  evaluate(
    value: unknown,
    node: INode,
    input: INodeExecutionData[],
    parent: string,
    itemIndex: number,
  ): unknown {
    const executeData: IExecuteData = {
      node,
      data: { main: [input] },
      source: { main: [{ previousNode: parent }] },
    };
    return this.workflow.expression.getParameterValue(
      value as Parameters<Workflow['expression']['getParameterValue']>[0],
      createRunExecutionData({ resultData: { runData: this.#runData } }),
      0,
      itemIndex,
      node.name,
      input,
      'webhook',
      {},
      executeData,
    );
  }

  /** A `getNodeParameter` for `node`: a parameter n8n does not hold gives the fallback. */
  reader(node: INode, input: INodeExecutionData[], parent: string): ParameterReader {
    return (name, itemIndex, fallback) =>
      Object.hasOwn(node.parameters, name)
        ? this.evaluate(node.parameters[name], node, input, parent, itemIndex)
        : fallback;
  }
}
