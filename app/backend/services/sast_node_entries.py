"""Static declarations for common Node.js input adapters."""

MODULE_TYPES = {
    ("multer", "default"): "multer",
    ("ws", "WebSocketServer"): "websocket",
    ("ws", "Server"): "websocket",
    ("socket.io", "Server"): "socket.io",
    ("kafkajs", "Kafka"): "kafka",
}


def _text(node):
    return node.text.decode() if node is not None else ""


def _property(node):
    return _text(node.child_by_field_name("object")), _text(node.child_by_field_name("property"))


def _imports(statements):
    bindings = {}
    for statement in statements:
        if statement.type != "import_statement" or any(child.type == "type" for child in statement.children):
            continue
        module = _text(statement.child_by_field_name("source"))[1:-1]
        for clause in statement.named_children:
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                if part.type == "identifier":
                    bindings[_text(part)] = (module, "default")
                elif part.type == "named_imports":
                    for imp in part.named_children:
                        if imp.type != "import_specifier":
                            continue
                        symbol = imp.child_by_field_name("name")
                        bindings[_text(imp.child_by_field_name("alias") or symbol)] = (module, _text(symbol))
                elif part.type == "namespace_import":
                    bindings[_text(part.named_children[-1])] = (module, "*")
    return bindings


def _instances(statements, imports):
    bindings = {}
    for statement in statements:
        if statement.type != "lexical_declaration" or statement.children[0].type != "const":
            continue
        for declaration in statement.named_children:
            name = declaration.child_by_field_name("name")
            value = declaration.child_by_field_name("value")
            if name is None or name.type != "identifier" or value is None:
                continue
            call = value.child_by_field_name("function") or value.child_by_field_name("constructor")
            module_type = MODULE_TYPES.get(imports.get(_text(call)))
            if call is not None and call.type == "member_expression":
                receiver, method = _property(call)
                imported = imports.get(receiver)
                if imported and imported[1] == "*":
                    module_type = MODULE_TYPES.get((imported[0], method))
                elif bindings.get(receiver) == "kafka" and method == "consumer":
                    module_type = "consumer"
            if module_type:
                bindings[_text(name)] = module_type
    return bindings


def node_inputs(path, source):
    from bisect import bisect_right
    from tree_sitter_language_pack import get_parser

    parser = get_parser("typescript" if path.suffix == ".ts" else "javascript")
    raw = source.encode("utf-8")
    tree = parser.parse(raw)
    root = tree.root_node

    # Avoid constructing native Point objects on this binding. Tree-sitter
    # counts LF bytes, and start_byte is a UTF-8 offset, not a character index.
    starts = None

    def line_number(node):
        nonlocal starts
        if starts is None:
            starts = [0]
            while (pos := raw.find(b"\n", starts[-1])) != -1:
                starts.append(pos + 1)
        return bisect_right(starts, node.start_byte)

    if root.has_error:
        raise ValueError("Node source did not parse")
    statements = root.named_children
    imports = _imports(statements)
    bindings = _instances(statements, imports)
    local_names = {_text(n.child_by_field_name("name")) for statement in statements
                   for n in [statement, *statement.named_children]}
    allow_process = ("process" not in local_names and
                     imports.get("process") in {None, ("node:process", "default"), ("process", "default")})
    nodes = list(reversed(statements))
    while nodes:
        node = nodes.pop()
        # Restrict binding-based matches to module-level expressions.
        if node.type in {"function_declaration", "generator_function_declaration", "arrow_function",
                         "function_expression", "class_declaration", "statement_block", "method_definition"}:
            continue
        nodes.extend(reversed(node.named_children))
        if node.type == "call_expression":
            call = node.child_by_field_name("function")
            if call is None or call.type != "member_expression":
                continue
            receiver, method = _property(call)
            args = [arg for arg in node.child_by_field_name("arguments").named_children if arg.type != "comment"]
            kind = bindings.get(receiver)
            if kind == "multer" and method in {"single", "array", "fields", "any", "none"}:
                yield line_number(node), "Node multipart 中间件 · Multer"
            if kind in {"websocket", "socket.io"} and method == "on" and len(args) >= 2:
                if args[0].type == "string" and _text(args[0])[1:-1] == "connection":
                    yield line_number(node), "Node WebSocket 连接 · " + ("ws" if kind == "websocket" else "Socket.IO")
            if kind == "consumer" and method == "run" and args and args[0].type == "object":
                if any((_text(item.child_by_field_name("key")) or _text(item.child_by_field_name("name")) or _text(item))
                       in {"eachMessage", "eachBatch"} for item in args[0].named_children):
                    yield line_number(node), "Node 消息消费 · KafkaJS"
        if not allow_process or node.type not in {"member_expression", "subscript_expression"}:
            continue
        obj = node.child_by_field_name("object")
        if obj is None or obj.type != "member_expression" or _property(obj) != ("process", "env"):
            continue
        parent = node.parent
        if (parent.type in {"assignment_expression", "augmented_assignment_expression"}
                and parent.child_by_field_name("left") == node) or parent.type == "update_expression":
            continue
        if parent.type == "unary_expression" and parent.children[0].type == "delete":
            continue
        yield line_number(node), "Node 环境配置读取"
