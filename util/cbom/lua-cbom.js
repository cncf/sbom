// shortcut: only literal OpenSSL digest/cipher constructors are recognized; expand when broader rules are verified.
const fs = require('fs');
const parser = require('/opt/luaparse/luaparse.js');

const hashes = {md5: 'MD5', sha1: 'SHA-1', sha224: 'SHA-224', sha256: 'SHA-256',
  sha384: 'SHA-384', sha512: 'SHA-512'};
const counts = {scanned: 0, 'parse-error': 0, 'too-large': 0};
const assets = new Map();
function walk(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (node.type) visit(node);
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) value.forEach(item => walk(item, visit));
    else if (value && typeof value === 'object') walk(value, visit);
  }
}
function imported(node) {
  if (node?.type !== 'CallExpression' || node.base?.type !== 'Identifier' ||
      node.base.name !== 'require' || node.arguments.length !== 1 ||
      node.arguments[0].type !== 'StringLiteral') return null;
  const module = node.arguments[0].value;
  return ['openssl', 'openssl.digest', 'openssl.cipher'].includes(module) ? module : null;
}
function expression(node, aliases, trustedRequire) {
  if (node?.type === 'Identifier') return aliases.get(node.name) || null;
  if (node?.type === 'MemberExpression' && node.indexer === '.') {
    const base = expression(node.base, aliases, trustedRequire);
    return base ? `${base}.${node.identifier.name}` : null;
  }
  return trustedRequire ? imported(node) : null;
}
for (const file of fs.readdirSync('/src').sort()) {
  if (!file.endsWith('.lua')) continue;
  const path = `/src/${file}`;
  if (fs.statSync(path).size > 1024 * 1024) { counts['too-large']++; continue; }
  const source = fs.readFileSync(path, 'utf8');
  let tree;
  try { tree = parser.parse(source, {locations: true, luaVersion: '5.3', encodingMode: 'x-user-defined'}); }
  catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    counts['parse-error']++;
    continue;
  }
  counts.scanned++;
  const definitions = new Map();
  function record(name, value) {
    const entries = definitions.get(name) || [];
    entries.push(value);
    definitions.set(name, entries);
  }
  walk(tree, node => {
    if (node.type === 'FunctionDeclaration') {
      if (node.identifier?.type === 'Identifier') record(node.identifier.name, null);
      for (const parameter of node.parameters) {
        if (parameter.type === 'Identifier') record(parameter.name, null);
      }
    }
    if (node.type === 'ForNumericStatement' && node.variable.type === 'Identifier')
      record(node.variable.name, null);
    if (node.type === 'ForGenericStatement')
      for (const variable of node.variables) record(variable.name, null);
    if (node.type !== 'LocalStatement' && node.type !== 'AssignmentStatement') return;
    for (let i = 0; i < node.variables.length; i++) {
      const variable = node.variables[i];
      if (variable.type === 'Identifier')
        record(variable.name, node.type === 'LocalStatement' ? imported(node.init[i]) : null);
      else if (variable.type === 'MemberExpression' && variable.base?.type === 'Identifier')
        record(variable.base.name, null);
    }
  });
  const trustedRequire = !definitions.has('require');
  const aliases = new Map([...definitions].filter(([, values]) => trustedRequire && values.length === 1 && values[0])
    .map(([name, values]) => [name, values[0]]));
  walk(tree, node => {
    if (node.type !== 'CallExpression' || node.arguments[0]?.type !== 'StringLiteral') return;
    const target = expression(node.base, aliases, trustedRequire);
    const value = node.arguments[0].value.toLowerCase();
    let name, primitive;
    if (['openssl.digest.new', 'openssl.digest.get'].includes(target)) {
      name = hashes[value]; primitive = 'hash';
    } else if (target === 'openssl.cipher.new') {
      const match = /^aes-(128|192|256)-(cbc|ctr|ecb|gcm|ccm)$/.exec(value);
      if (match) { name = value.toUpperCase(); primitive = 'block-cipher'; }
    }
    if (!name) return;
    const key = `${name}/${primitive}`;
    if (!assets.has(key)) assets.set(key, {
      type: 'cryptographic-asset', 'bom-ref': `algorithm/${assets.size}`, name,
      cryptoProperties: {assetType: 'algorithm', algorithmProperties: {primitive}},
      evidence: {occurrences: []}
    });
    assets.get(key).evidence.occurrences.push({location: file, line: node.loc.start.line});
  });
}
fs.writeFileSync('/out/cbom.json', JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
  metadata: {properties: [{name: 'cncf:cbom:luaFileCounts', value: JSON.stringify(counts)}]},
  components: [...assets.values()]
}));
