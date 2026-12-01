#!/usr/bin/env node
// Refreshes the public suffix list inside the browser extension.
//
// The extension uses the list for one decision: whether two host names belong
// to the same site (sameSite in background.js), so that a login waiting to be
// saved follows a redirect from login.example.com to app.example.com but not
// from one tenant of a shared domain (a.github.io) to another.
//
// The rules live at the end of background.js, between two marker lines, in
// all three copies (chrome, firefox, safari). This script rewrites that block
// and nothing else, then loads each file and checks a few known answers.
//
// Usage: node scripts/update-public-suffix-list.mjs [public_suffix_list.dat]
//
// Without an argument the list is downloaded from publicsuffix.org. An old
// list is not dangerous: a suffix it does not know is handled by the default
// rule (the last label), which is how every name was handled before 0.3.3.
// Refreshing it now and then, with an extension release that is happening
// anyway, is enough. Changing background.js needs a version bump like any
// other change to the extension.

import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { domainToASCII, fileURLToPath } from "node:url";
import vm from "node:vm";

const SOURCE_URL = "https://publicsuffix.org/list/public_suffix_list.dat";
const BEGIN = "// ===BEGIN PUBLIC SUFFIX LIST===";
const END = "// ===END PUBLIC SUFFIX LIST===";
const BROWSERS = ["chrome", "firefox", "safari"];
const LINE_WIDTH = 100;

const repoDir = join(dirname(fileURLToPath(import.meta.url)), "..");

async function readList(path) {
  if (path) {
    return readFile(path, "utf8");
  }
  const response = await fetch(SOURCE_URL);
  if (!response.ok) {
    throw new Error(`${SOURCE_URL} answered ${response.status}`);
  }
  return response.text();
}

// Returns the rules in the form the extension compares against: lower case,
// punycode (what URL.hostname gives), "*." and "!" kept as prefixes.
function parseRules(text) {
  const rules = new Set();
  for (const line of text.split(/\r?\n/)) {
    const rule = line.trim().split(/\s+/)[0].toLowerCase();
    if (!rule || rule.startsWith("//")) {
      continue;
    }
    const prefix = rule.startsWith("!") ? "!" : rule.startsWith("*.") ? "*." : "";
    const name = domainToASCII(rule.slice(prefix.length));
    if (!name || !/^[a-z0-9.-]+$/.test(name) || name.startsWith(".") || name.endsWith(".")) {
      throw new Error(`cannot read the rule "${rule}"`);
    }
    // A plain single-label rule ("com") says what the default rule says.
    if (!prefix && !name.includes(".")) {
      continue;
    }
    rules.add(prefix + name);
  }
  return [...rules].sort();
}

function headerValue(text, name) {
  const match = text.match(new RegExp(`^// ${name}: (\\S+)`, "m"));
  return match ? match[1] : "unknown";
}

function buildBlock(text, rules) {
  const lines = [];
  let line = "";
  for (const rule of rules) {
    if (line && line.length + 1 + rule.length > LINE_WIDTH) {
      lines.push(line);
      line = "";
    }
    line = line ? `${line} ${rule}` : rule;
  }
  if (line) {
    lines.push(line);
  }
  return [
    BEGIN,
    "// Written by scripts/update-public-suffix-list.mjs. Do not edit by hand.",
    `// Source: ${SOURCE_URL}`,
    `// Version ${headerValue(text, "VERSION")}, commit ${headerValue(text, "COMMIT")}.`,
    "//",
    "// The rules are data from the Public Suffix List, which is subject to the",
    "// terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not",
    "// distributed with this file, You can obtain one at",
    "// https://mozilla.org/MPL/2.0/.",
    "//",
    "// Names are in punycode. Single-label rules are left out because the",
    "// default rule covers them.",
    "const PUBLIC_SUFFIX_RULES = `",
    ...lines,
    "`;",
    END
  ].join("\n");
}

function replaceBlock(source, block) {
  const begin = source.indexOf(BEGIN);
  const end = source.indexOf(END);
  if (begin === -1 && end === -1) {
    return `${source.replace(/\s+$/, "")}\n\n${block}\n`;
  }
  if (begin === -1 || end === -1 || end < begin) {
    throw new Error("the marker lines of the list are damaged");
  }
  return source.slice(0, begin) + block + source.slice(end + END.length);
}

// Runs the background script far enough to call its sameSite function: the
// browser API is replaced by an object that accepts every call.
function loadSameSite(source) {
  const anything = new Proxy(function () {}, {
    get: (target, key) => (key === "then" ? undefined : anything),
    apply: () => anything
  });
  const context = vm.createContext({ chrome: anything, URL, console });
  vm.runInContext(source, context);
  return context.sameSite;
}

const KNOWN_ANSWERS = [
  ["example.com", "example.com", true],
  ["login.example.com", "app.example.com", true],
  ["login.example.com", "example.com", true],
  ["login.example.com", "login.example.org", false],
  ["a.github.io", "b.github.io", false],
  ["www.a.github.io", "a.github.io", true],
  ["github.io", "a.github.io", false],
  ["login.example.co.uk", "shop.example.co.uk", true],
  ["one.co.uk", "two.co.uk", false],
  ["a.b.ck", "c.b.ck", false], // *.ck
  ["www.ck", "shop.www.ck", true], // !www.ck
  ["city.kawasaki.jp", "town.city.kawasaki.jp", true], // !city.kawasaki.jp
  ["a.xn--55qx5d.cn", "b.xn--55qx5d.cn", false], // a suffix written in Chinese
  ["login.intra.corp", "app.intra.corp", true], // no rule: the last label is the suffix
  ["app.corp", "login.corp", false],
  ["intranet", "intranet", true],
  ["10.0.0.1", "10.0.0.2", false],
  ["10.0.0.1", "10.0.0.1", true],
  ["[::1]", "[::1]", true],
  ["Login.Example.com.", "app.example.com", true]
];

function check(browser, source) {
  const sameSite = loadSameSite(source);
  for (const [a, b, expected] of KNOWN_ANSWERS) {
    for (const [left, right] of [[a, b], [b, a]]) {
      if (sameSite(left, right) !== expected) {
        throw new Error(`${browser}: sameSite("${left}", "${right}") must be ${expected}`);
      }
    }
  }
}

const text = await readList(process.argv[2]);
const rules = parseRules(text);
if (rules.length < 5000) {
  throw new Error(`only ${rules.length} rules found; this is not the whole list`);
}
const block = buildBlock(text, rules);

const updated = [];
for (const browser of BROWSERS) {
  const path = join(repoDir, "browser-extension", browser, "background.js");
  const source = replaceBlock(await readFile(path, "utf8"), block);
  check(browser, source);
  updated.push([path, source]);
}
// Written only after every copy passed, so a failure leaves all three alone.
for (const [path, source] of updated) {
  await writeFile(path, source);
}
console.log(`${rules.length} rules, list version ${headerValue(text, "VERSION")}, written to ${BROWSERS.join(", ")}.`);
