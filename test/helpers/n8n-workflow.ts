/**
 * Evaluates node parameters and webhook description fields the way n8n
 * does: a real n8n-workflow Workflow (which applies the node's parameter
 * defaults and leaves out parameters hidden by displayOptions) resolves
 * expressions against the node's parameters and the input items.
 */
import { Workflow } from 'n8n-workflow';
import type {
  INode,
  INodeExecutionData,
  INodeType,
  INodeTypes,
  INodeParameters,
  NodeParameterValueType,
} from 'n8n-workflow';

/** The INodeTypes registry n8n-workflow needs, serving `nodeType` for any name. */
function registryOf(nodeType: INodeType): INodeTypes {
  return {
    getByName: () => nodeType,
    getByNameAndVersion: () => nodeType,
    getKnownTypes: () => ({}),
  };
}

/** A one-node workflow holding a node of `nodeType` with `parameters`, and that node. */
function workflowOf(
  nodeType: INodeType,
  parameters: INodeParameters,
): { workflow: Workflow; node: INode } {
  const node = {
    id: 'node-1',
    name: nodeType.description.displayName,
    type: nodeType.description.name,
    typeVersion: 1,
    position: [0, 0] as [number, number],
    parameters,
  };
  const workflow = new Workflow({
    id: 'workflow-1',
    nodes: [node],
    connections: {},
    active: false,
    nodeTypes: registryOf(nodeType),
  });
  const workflowNode = workflow.nodes[node.name];
  if (workflowNode === undefined) throw new Error('the workflow lost the node');
  return { workflow, node: workflowNode };
}

/**
 * The value n8n computes for webhook description field `field` (for
 * example `responseMode`) of the node's first webhook, for a node with
 * `parameters`.
 */
export function evaluateWebhookField(
  nodeType: INodeType,
  parameters: INodeParameters,
  field: string,
): NodeParameterValueType {
  const [webhook] = nodeType.description.webhooks ?? [];
  if (webhook === undefined) throw new Error('the node declares no webhook');
  const { workflow, node } = workflowOf(nodeType, parameters);
  return workflow.expression.getSimpleParameterValue(
    node,
    webhook[field],
    'manual',
    {},
  ) as NodeParameterValueType;
}

/** Reads one parameter for one item, like `getNodeParameter` in an execute context. */
export type ParameterReader = (name: string, itemIndex: number, fallback?: unknown) => unknown;

/**
 * A `getNodeParameter` stand-in for a node of `nodeType` with `parameters`
 * run on `items`: a parameter n8n does not hold (hidden for the chosen
 * options) gives the fallback; any other is resolved for the item, with
 * expressions such as `={{ $json.field }}` evaluated against it.
 */
export function parameterReader(
  nodeType: INodeType,
  parameters: INodeParameters,
  items: INodeExecutionData[],
): ParameterReader {
  const { workflow, node } = workflowOf(nodeType, parameters);
  return (name, itemIndex, fallback) => {
    if (!Object.hasOwn(node.parameters, name)) return fallback;
    const value = node.parameters[name];
    return workflow.expression.getParameterValue(
      value,
      null,
      0,
      itemIndex,
      node.name,
      items,
      'manual',
      {},
    );
  };
}
