"use strict";

// Read source through stdin. The parser and scope checker never load the project.
const fs = require("node:fs");
const {parse} = require("@babel/parser");
const traverse = require("@babel/traverse").default;

const extension = process.argv[2];
const plugins = [];
if ([".ts", ".tsx", ".mts"].includes(extension)) plugins.push("typescript");
if ([".jsx", ".tsx"].includes(extension)) plugins.push("jsx");
const tree = parse(fs.readFileSync(0, "utf8"), {sourceType: "unambiguous", plugins});
const watched = new Set(["fetch", "JSON"]);

function objectEntries(node) {
    if (node?.type !== "ObjectExpression") return null;
    const values = new Map();
    for (const property of node.properties) {
        if (property.type !== "ObjectProperty" || property.computed) return null;
        const key = property.key.name ?? property.key.value;
        if (typeof key !== "string" || key === "__proto__" || values.has(key)) return null;
        values.set(key, property.value);
    }
    return values;
}

function isFirstStatement(path, fn) {
    let parent = path.parentPath;
    if (parent.isAwaitExpression()) parent = parent.parentPath;
    if (parent.isVariableDeclarator() && parent.parentPath.isVariableDeclaration({kind: "const"}) &&
        parent.parentPath.node.declarations.length === 1 && parent.node.id.type === "Identifier") {
        parent = parent.parentPath;
    }
    return (parent.isReturnStatement() || parent.isExpressionStatement() || parent.isVariableDeclaration()) &&
        fn.node.body.body[0] === parent.node;
}

function propertyName(node) {
    if (!node?.computed && node?.property?.type === "Identifier") return node.property.name;
    if (node?.computed && node?.property?.type === "StringLiteral") return node.property.value;
    return null;
}

function writesBuiltin(target) {
    if (!target) return false;
    if (target.isMemberExpression()) {
        const root = target.node.object;
        return (root.type === "Identifier" && ["globalThis", "window", "global", "self"].includes(root.name) &&
                watched.has(propertyName(target.node))) ||
            (root.type === "Identifier" && root.name === "JSON" && propertyName(target.node) === "stringify");
    }
    return Object.keys(target.getBindingIdentifiers()).some(name => watched.has(name));
}

const requests = [];
let dynamic = false;
traverse(tree, {
    AssignmentExpression(path) { dynamic ||= writesBuiltin(path.get("left")); },
    UpdateExpression(path) { dynamic ||= writesBuiltin(path.get("argument")); },
    UnaryExpression(path) {
        if (path.node.operator === "delete") dynamic ||= writesBuiltin(path.get("argument"));
    },
    CallExpression(path) {
        const {node, scope} = path;
        if (node.callee.type === "Identifier" && node.callee.name === "eval" && !scope.getBinding("eval")) {
            dynamic = true;
        }
        if (node.callee.type !== "Identifier" || node.callee.name !== "fetch" ||
            scope.getBinding("fetch") || scope.getBinding("JSON") || node.arguments.length !== 2) return;
        const fn = path.getFunctionParent();
        if (!fn?.isFunctionDeclaration() || fn.getFunctionParent() || fn.node.generator ||
            !fn.node.params.every(param => param.type === "Identifier") || !isFirstStatement(path, fn)) return;
        const [url, config] = node.arguments;
        const options = objectEntries(config);
        if (url.type !== "StringLiteral" || options?.size !== 3) return;
        const method = options.get("method");
        const headers = objectEntries(options.get("headers"));
        const contentType = headers && [...headers].find(([name]) => name.toLowerCase() === "content-type");
        const body = options.get("body");
        if (method?.type !== "StringLiteral" || contentType?.[1]?.type !== "StringLiteral" ||
            headers.size !== 1 || contentType[1].value.toLowerCase() !== "application/json" ||
            body?.type !== "CallExpression" || body.arguments.length !== 1 ||
            body.callee.type !== "MemberExpression" || body.callee.object.type !== "Identifier" ||
            body.callee.object.name !== "JSON" || propertyName(body.callee) !== "stringify") return;
        const fields = objectEntries(body.arguments[0]);
        if (!fields || fields.has("toJSON")) return;
        const parameters = new Set(fn.node.params.map(param => param.name));
        if ([...fields.values()].some(value => !["StringLiteral", "NumericLiteral", "BooleanLiteral", "NullLiteral"].includes(value.type)
                && !(value.type === "Identifier" && parameters.has(value.name)))) return;
        requests.push({
            entry: fn.node.loc.start.line, call: node.loc.start.line,
            route: url.value, method: method.value.toUpperCase(),
            fields: [...fields].filter(([,value]) => value.type === "Identifier" && parameters.has(value.name))
                .map(([key, value]) => [key, value.name]),
        });
    },
});
process.stdout.write(JSON.stringify(dynamic ? [] : requests));
