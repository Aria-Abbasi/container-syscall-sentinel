import { useState, type ReactElement } from "react";

import { flattenTree, type TreeNode } from "../lib/tree";

interface Props {
  nodes: TreeNode[];
  containerNames: Record<string, string>;
}

export function ProcessTree({ nodes, containerNames }: Props): JSX.Element {
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set(nodes.map((node) => node.pid)));

  const toggle = (pid: number): void => {
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(pid)) {
        next.delete(pid);
      } else {
        next.add(pid);
      }
      return next;
    });
  };

  const expandAll = (): void => {
    setExpanded(new Set(flattenTree(nodes).map((node) => node.pid)));
  };

  const collapseAll = (): void => {
    setExpanded(new Set());
  };

  const renderNode = (node: TreeNode): ReactElement => {
    const hasChildren = node.children.length > 0;
    const open = expanded.has(node.pid);
    const label = containerNames[node.container_id ?? ""] ?? (node.container_id ?? "host");
    return (
      <li key={node.pid} className="tree-node">
        <div className="tree-row" style={{ paddingLeft: 10 + node.depth * 18 }}>
          {hasChildren ? (
            <button
              type="button"
              className="tree-toggle"
              aria-expanded={open}
              aria-label={(open ? "Collapse " : "Expand ") + node.comm + " pid " + node.pid}
              onClick={() => toggle(node.pid)}
            >
              {open ? "\u2212" : "+"}
            </button>
          ) : (
            <span className="tree-spacer" aria-hidden="true" />
          )}
          <span className="tree-comm">{node.comm}</span>
          <span className="tree-pid">pid {node.pid}</span>
          <span className="tree-uid">uid {node.uid}</span>
          <span className={"tree-container" + (node.container_id ? "" : " tree-host")}>{label}</span>
          <span className="tree-argv" title={node.argv.join(" ")}>
            {node.argv.join(" ") || node.comm}
          </span>
        </div>
        {hasChildren && open ? (
          <ul className="tree-children">{node.children.map((child) => renderNode(child))}</ul>
        ) : null}
      </li>
    );
  };

  return (
    <section className="panel process-tree" aria-label="Live process tree">
      <header className="panel-header">
        <h2>Process tree</h2>
        <span className="panel-meta">{flattenTree(nodes).length} processes</span>
        <div className="panel-actions">
          <button type="button" className="tiny-button" onClick={expandAll}>
            Expand all
          </button>
          <button type="button" className="tiny-button" onClick={collapseAll}>
            Collapse all
          </button>
        </div>
      </header>
      {nodes.length === 0 ? (
        <div className="empty-state compact">
          <h3>No processes observed</h3>
          <p>Start the collector with SENTINEL_COLLECTOR=proc to populate the live tree.</p>
        </div>
      ) : (
        <ul className="tree-root">{nodes.map((node) => renderNode(node))}</ul>
      )}
    </section>
  );
}
