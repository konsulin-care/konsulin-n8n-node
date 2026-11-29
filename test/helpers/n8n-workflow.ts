/**
 * Evaluates a node's webhook description fields the way n8n does: a real
 * n8n-workflow Workflow (which applies the node's parameter defaults)
 * resolves the expression template against the node's parameters.
 */
import { Workflow } from 'n8n-workflow';
import type { INodeType, INodeTypes, INodeParameters, NodeParameterValueType } from 'n8n-workflow';

/** The INodeTypes registry n8n-workflow needs, serving `nodeType` for any name. */
function registryOf(nodeType: INodeType): INodeTypes {
  return {
    getByName: () => nodeType,
    getByNameAndVersion: () => nodeType,
    getKnownTypes: () => ({}),
  };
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
  const node = {
    id: 'node-1',
    name: 'Trigger',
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
  return workflow.expression.getSimpleParameterValue(
    workflowNode,
    webhook[field],
    'manual',
    {},
  ) as NodeParameterValueType;
}
