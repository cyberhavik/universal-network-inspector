const test = require("node:test"),
  assert = require("node:assert/strict");
const parse = require("../firewall.js");
function rows(Backend, lines) {
  return lines.map((text, i) => ({
    Backend,
    State: "Observed",
    Line: i + 1,
    "Rule or output": text,
  }));
}
test("Preserve raw line numbers and isolate status rows", () => {
  const data = rows("nft", [
    "table inet firewalld { # handle 3",
    "flags owner,persist",
    "",
    "ct helper helper-netbios-ns-udp {",
    'type "netbios-ns" protocol udp',
    "}",
    "chain mangle_PREROUTING { # handle 103",
    " type filter hook prerouting priority mangle + 10; policy accept;",
    ' iifname "wlo1" jump next # handle 319',
    ' tcp dport 443 accept comment "drop" # handle 11',
    "}",
    "}",
  ]);
  const { raw, entries, sources } = parse([
    ...data,
    {
      Backend: "ufw",
      State: "Unavailable",
      "Rule or output": "ufw: tool not installed",
    },
    { Backend: "direct", State: "Empty", "Rule or output": "No output" },
  ]);
  assert.equal(raw.length, 12);
  assert.equal(raw[2].Output, "");
  assert.equal(sources.get("ufw").state, "Not installed");
  assert.equal(sources.get("direct").lines, 0);
  assert.deepEqual(
    entries.map((r) => r.Type),
    ["Chain policy", "JUMP", "ACCEPT"],
  );
  assert.equal(entries[1].Context, "inet firewalld / mangle_PREROUTING");
  assert.equal(entries[1].Line, 9);
  assert.match(entries[1].Original, /handle 319/);
});
test("Keep live and saved contexts separate and preserve permissions errors", () => {
  const { entries, sources } = parse([
    ...rows("iptables-save", [
      "*filter",
      ":INPUT DROP [0:0]",
      "-A INPUT -p tcp -j ACCEPT",
      "COMMIT",
    ]),
    ...rows("firewalld live zones", [
      "public (active)",
      "  services: ssh",
      "  ports:",
      "  rich rules:",
      "    rule family=ipv4 drop",
    ]),
    ...rows("firewalld saved policies", ["docker", "  target: ACCEPT"]),
    {
      Backend: "nft",
      State: "Unavailable",
      "Rule or output": "Permission denied",
    },
  ]);
  assert.equal(sources.get("nft").state, "Unavailable");
  assert.deepEqual(
    entries.map((r) => r.Context),
    [
      "filter / INPUT",
      "filter / INPUT",
      "public (active)",
      "public (active)",
      "docker",
    ],
  );
  assert.equal(entries[1].Type, "ACCEPT");
});
