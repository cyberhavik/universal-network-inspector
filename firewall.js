"use strict";
// Interpret common display formats conservatively. Always retain the source line.
function firewallSnapshot(data) {
  const sources = new Map(),
    raw = [],
    entries = [];
  for (const row of data) {
    const { Backend: name, State: state, Line: line } = row;
    const text = String(row["Rule or output"] ?? "");
    if (!sources.has(name))
      sources.set(name, {
        name,
        state,
        lines: 0,
        entries: 0,
        context: "",
        table: "",
        message: "",
      });
    const source = sources.get(name);
    if (state !== "Observed") {
      source.state =
        state === "Unavailable" &&
        /tool not installed|command not found/i.test(text)
          ? "Not installed"
          : state;
      source.message = text;
      continue;
    }
    source.lines++;
    raw.push({ Backend: name, Line: line, Output: text });
    const value = text.trim();
    if (!value || value.startsWith("#")) continue;
    const add = (kind, detail, context = source.context) => {
      source.entries++;
      entries.push({
        Backend: name,
        Context: context || "—",
        Type: kind,
        Details: detail,
        Line: line,
        Original: text,
      });
    };
    if (name === "nft") {
      const statement = value.replace(/\s+#\s*handle\s+\d+.*$/, "").trim();
      const table = statement.match(/^table\s+(.+?)\s*\{/);
      const chain = statement.match(/^chain\s+(.+?)\s*\{/);
      if (table) {
        source.table = table[1];
        source.context = "";
        continue;
      }
      if (chain) {
        source.context = [source.table, chain[1]].filter(Boolean).join(" / ");
        continue;
      }
      if (statement === "}") {
        source.context = "";
        continue;
      }
      if (!source.context || !statement || /^(flags|comment)\s/.test(statement))
        continue;
      if (/^type\s/.test(statement)) {
        add("Chain policy", statement);
        continue;
      }
      const action = statement
        .replace(/"(?:[^"\\]|\\.)*"/g, "")
        .match(
          /(?:^|\s)(accept|drop|reject|return|jump|goto|masquerade|dnat|snat|redirect|queue|continue)(?=\s|$|;)/i,
        );
      add(action ? action[1].toUpperCase() : "Expression", statement);
    } else if (name.includes("tables") && name.endsWith("-save")) {
      if (value.startsWith("*")) {
        source.table = value.slice(1);
        continue;
      }
      const policy = value.match(/^:(\S+)\s+(\S+)/);
      const rule = value.match(/^-A\s+(\S+)\s+(.+)/);
      if (policy && policy[2] !== "-")
        add("Chain policy", policy[2], source.table + " / " + policy[1]);
      if (rule)
        add(
          rule[2].match(/(?:^|\s)-(?:j|g)\s+(\S+)/)?.[1] || "Rule",
          rule[2],
          source.table + " / " + rule[1],
        );
    } else if (name.startsWith("firewalld ")) {
      if (name.endsWith(" direct")) {
        add("Direct rule", value);
        continue;
      }
      if (!/^\s/.test(text)) {
        source.context = value;
        source.rich = false;
        continue;
      }
      const field = value.match(/^([\w-]+(?: [\w-]+)*):\s*(.*)$/);
      if (field) {
        source.rich = field[1] === "rich rules";
        if (field[2]) add(field[1], field[2]);
      } else if (source.rich || value.startsWith("rule "))
        add("Rich rule", value);
      else add("Setting", value);
    } else if (name === "ufw") {
      if (!/^(?:To\s+Action|--)/.test(value)) add("UFW", value);
    } else add("Output", value);
  }
  return { sources, raw, entries };
}
if (typeof module !== "undefined") module.exports = firewallSnapshot;
