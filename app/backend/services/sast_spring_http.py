"""Spring MVC JSON request references from cited Java source."""

import re

from backend.services.sast_static_path import read_path_source


SPRING = "org.springframework.web.bind.annotation"
JSON_PROPERTY = "com.fasterxml.jackson.annotation.JsonProperty"
METHOD_MAPPINGS = {"PostMapping": "post", "PutMapping": "put", "PatchMapping": "patch"}
_DECLARATIONS = {"class_declaration", "record_declaration", "interface_declaration",
                 "annotation_type_declaration", "enum_declaration", "type_parameter"}
_MODELS = {"record_declaration", "class_declaration"}
_ANNOTATIONS = {"annotation", "marker_annotation"}
_COMMENTS = {"line_comment", "block_comment"}
_ROUTE = re.compile(r"/?[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?")
_FIELD = re.compile(r"[A-Za-z_$][A-Za-z0-9_$-]*")


def _field(node, name):
    return node.child_by_field_name(name) if node is not None else None


def _nodes(node):
    return [child for child in node.named_children if child.type not in _COMMENTS] if node is not None else []


def _text(node):
    return node.text.decode("utf-8") if node is not None else ""


def _name(node):
    return _text(_field(node, "name"))


def _line(node):
    return node.start_point.row + 1


def _modifiers(node):
    return next((child for child in _nodes(node) if child.type == "modifiers"), None)


def _annotations(node):
    return [child for child in _nodes(_modifiers(node)) if child.type in _ANNOTATIONS]


def _flags(node):
    modifiers = _modifiers(node)
    return {child.type for child in modifiers.children if not child.is_named} if modifiers is not None else set()


def _literal(node):
    if node is not None and node.type == "string_literal":
        match = re.fullmatch(r'"([^"\\\r\n]*)"', _text(node))
        if match:
            return match[1]
    return None


def _arguments(annotation):
    nodes = _nodes(_field(annotation, "arguments"))
    if len(nodes) == 1 and nodes[0].type != "element_value_pair":
        return {"value": nodes[0]}
    result = {}
    for node in nodes:
        key, value = _text(_field(node, "key")), _field(node, "value")
        if not key or key in result or value is None:
            return None
        result[key] = value
    return result


class JavaSource:
    def __init__(self, root):
        self.types = [node for node in _nodes(root) if node.type in _DECLARATIONS]
        self.package = ""
        self.imports = set()
        self.wildcards = set()
        self.static_imports = set()
        for node in _nodes(root):
            if node.type == "package_declaration":
                self.package = _text(_nodes(node)[-1])
            if node.type == "import_declaration":
                names = _nodes(node)
                if any(child.type == "static" for child in node.children):
                    self.static_imports.add("*" if names[-1].type == "asterisk" else _text(names[0]).rsplit(".", 1)[-1])
                elif names[-1].type == "asterisk":
                    self.wildcards.add(_text(names[0]))
                else:
                    self.imports.add(_text(names[0]))
        self.declared = set()
        pending = list(self.types)
        while pending:
            node = pending.pop()
            if node.type in _DECLARATIONS:
                self.declared.add(_name(node) or _text(next(iter(_nodes(node)), None)))
            pending.extend(_nodes(node))

    def resolves(self, name, qualified):
        package, simple = qualified.rsplit(".", 1)
        if name == qualified:
            return True
        if name != simple or name in self.declared or {name, "*"} & self.static_imports:
            return False
        choices = {item for item in self.imports if item.rsplit(".", 1)[-1] == simple}
        return choices == {qualified} if choices else (
            self.wildcards == {package} or not self.wildcards and package in {"java.lang", self.package})

    def spring(self, annotation, name):
        return self.resolves(_name(annotation), SPRING + "." + name)


def _read_java(root, name, sources):
    source = read_path_source(root, name, sources)
    if not source:
        return None
    from tree_sitter_language_pack import get_parser

    tree = get_parser("java").parse(source.encode("utf-8"))
    return None if tree.root_node.has_error else JavaSource(tree.root_node)


def _mapping(unit, annotation, *, prefix=False):
    args = _arguments(annotation)
    if args is None or args.keys() - {"value", "path", "method", "consumes", "produces"}:
        return None
    if "value" in args and "path" in args:
        return None
    for constraint in ("consumes", "produces"):
        if constraint in args and _literal(args[constraint]) != "application/json":
            return None
    raw_path = args.get("path", args.get("value"))
    path = _literal(raw_path) if raw_path is not None else ""
    if path not in {"", "/"} and (path is None or not _ROUTE.fullmatch(path)):
        return None
    path = "/" + path.lstrip("/") if path else ""
    short = _name(annotation).rsplit(".", 1)[-1]
    method = METHOD_MAPPINGS.get(short)
    if prefix:
        if "method" in args:
            return None
    elif short == "RequestMapping":
        value = args.get("method")
        owner, field = _text(_field(value, "object")), _text(_field(value, "field"))
        if not unit.resolves(owner, SPRING + ".RequestMethod") or field not in {
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"
        }:
            return None
        method = field.lower()
    elif "method" in args:
        return None
    return path, method


def _handler(unit, method, route, line):
    matches = []
    unresolved = False
    for controller in unit.types:
        markers = _annotations(controller)
        if controller.type != "class_declaration" or not any(unit.spring(mark, "RestController") for mark in markers):
            continue
        prefixes = [mark for mark in markers if unit.spring(mark, "RequestMapping")]
        prefix = _mapping(unit, prefixes[0], prefix=True) if len(prefixes) == 1 else ("", None)
        if (len(prefixes) > 1 or prefix is None or len(markers) != len(prefixes) + 1
                or _field(controller, "superclass") is not None or _field(controller, "interfaces") is not None):
            unresolved = True
            continue
        for member in _nodes(_field(controller, "body")):
            if member.type != "method_declaration":
                continue
            annotations = [mark for mark in _annotations(member)
                           if any(unit.spring(mark, label) for label in (*METHOD_MAPPINGS, "RequestMapping"))]
            if not annotations:
                continue
            mapping = _mapping(unit, annotations[0]) if len(annotations) == 1 else None
            if mapping is None:
                # Unknown conditions and patterns may describe the same request.
                unresolved = True
                continue
            suffix, verb = mapping
            full = prefix[0].rstrip("/") + suffix if suffix else prefix[0]
            if verb == method and (full or "/") == route:
                matches.append((controller, member, annotations[0]))
    if not unresolved and len(matches) == 1 and _line(matches[0][2]) == line:
        return matches[0][:2]
    return None


def _model(controller, unit, typename, external=None, line=None):
    local = [node for node in [*unit.types, *_nodes(_field(controller, "body"))]
             if node.type in _DECLARATIONS and _name(node) == typename]
    if external is None:
        if len(local) == 1 and local[0].type in _MODELS:
            if not any(item.rsplit(".", 1)[-1] == typename for item in unit.imports):
                model = local[0]
                if model.type == "record_declaration" or model in unit.types or "static" in _flags(model):
                    return model, unit
        return None
    matches = [node for node in external.types
               if node.type in _MODELS and _line(node) == line]
    if len(matches) != 1:
        return None
    model = matches[0]
    symbol = _name(model)
    qualified = f"{external.package}.{symbol}" if external.package else symbol
    if len([node for node in external.types if _name(node) == symbol]) != 1 or symbol in unit.declared:
        return None
    if unit.package != external.package and "public" not in _flags(model):
        return None
    if "." in qualified:
        if unit.resolves(typename, qualified):
            return model, external
        if (typename == symbol and unit.package == external.package
                and not any(item.rsplit(".", 1)[-1] == symbol for item in unit.imports)):
            return model, external
    elif (not unit.package and typename == symbol and not unit.wildcards
          and not any(item.rsplit(".", 1)[-1] == symbol for item in unit.imports)):
        return model, external
    return None


def _record_fields(model, unit):
    if (_annotations(model) or _nodes(_field(model, "body"))
            or _field(model, "type_parameters") is not None or _field(model, "interfaces") is not None):
        return {}
    fields = {}
    for param in _nodes(_field(model, "parameters")):
        if param.type != "formal_parameter":
            return {}
        member = _name(param)
        annotations = _annotations(param)
        key = member
        if annotations:
            if len(annotations) != 1 or not unit.resolves(_name(annotations[0]), JSON_PROPERTY):
                return {}
            args = _arguments(annotations[0])
            key = _literal(args["value"]) if args and args.keys() == {"value"} else None
        if not key or not _FIELD.fullmatch(key) or key in fields.values() or member in fields:
            return {}
        fields[member] = key
    return fields


def _bean_getter(method, name, field_type):
    statements = _nodes(_field(method, "body"))
    if (_flags(method) != {"public"} or _annotations(method) or _nodes(_field(method, "parameters"))
            or _text(_field(method, "type")) != field_type or len(statements) != 1
            or statements[0].type != "return_statement"):
        return False
    values = _nodes(statements[0])
    return len(values) == 1 and _text(values[0]) in {name, f"this.{name}"}


def _bean_setter(method, name, field_type):
    statements = _nodes(_field(method, "body"))
    parameters = _nodes(_field(method, "parameters"))
    if (_flags(method) != {"public"} or _annotations(method)
            or _text(_field(method, "type")) != "void" or len(parameters) != 1 or len(statements) != 1
            or statements[0].type != "expression_statement"):
        return False
    param = parameters[0]
    if param.type != "formal_parameter" or _annotations(param) or _text(_field(param, "type")) != field_type:
        return False
    values = _nodes(statements[0])
    if len(values) != 1 or values[0].type != "assignment_expression":
        return False
    assignment = values[0]
    return (_text(_field(assignment, "operator")) == "="
            and _text(_field(assignment, "left")) == f"this.{name}"
            and _text(_field(assignment, "right")) == _name(param))


def _bean_fields(model):
    if (_annotations(model) or _field(model, "superclass") is not None
            or _field(model, "type_parameters") is not None or _field(model, "interfaces") is not None):
        return {}
    fields, methods = {}, {}
    for member in _nodes(_field(model, "body")):
        if member.type == "method_declaration" and _name(member) not in methods:
            methods[_name(member)] = member
        elif member.type == "field_declaration" and _flags(member) == {"private"} and not _annotations(member):
            declarations = member.children_by_field_name("declarator")
            if len(declarations) != 1 or _field(declarations[0], "value") is not None:
                return {}
            name = _name(declarations[0])
            if not re.fullmatch(r"[a-z](?:[a-z0-9][A-Za-z0-9]*)?", name) or name in fields:
                return {}
            fields[name] = _text(_field(member, "type"))
        else:
            return {}
    getters = {}
    for name, field_type in fields.items():
        suffix = name[0].upper() + name[1:]
        getter, setter = methods.pop("get" + suffix, None), methods.pop("set" + suffix, None)
        if not getter or not setter or not _bean_getter(getter, name, field_type) or not _bean_setter(setter, name, field_type):
            return {}
        getters["get" + suffix] = name
    return getters if not methods else {}


def _returned_field(unit, controller, handler, line, external=None, dto_line=None):
    parameters = _nodes(_field(handler, "parameters"))
    statements = _nodes(_field(handler, "body"))
    if len(parameters) != 1 or len(statements) != 1:
        return None
    param, returned = parameters[0], statements[0]
    annotations = _annotations(param)
    if (param.type != "formal_parameter" or len(annotations) != 1
            or not unit.spring(annotations[0], "RequestBody") or _arguments(annotations[0]) != {}
            or returned.type != "return_statement" or _line(returned) != line):
        return None
    values = _nodes(returned)
    if len(values) != 1 or values[0].type != "method_invocation":
        return None
    call = values[0]
    if _text(_field(call, "object")) != _name(param):
        return None
    args, accessor = _nodes(_field(call, "arguments")), _name(call)
    param_type = _field(param, "type")
    if param_type.type == "generic_type" and external is None:
        parts = _nodes(param_type)
        if len(parts) != 2:
            return None
        name, type_args = parts
        types = [_text(node) for node in _nodes(type_args)]
        if (unit.resolves(_text(name), "java.util.Map") and len(types) == 2
                and types[0] in {"String", "java.lang.String"} and accessor == "get" and len(args) == 1):
            key = _literal(args[0])
            return {key} if key is not None and _FIELD.fullmatch(key) else None
        return None
    model = _model(controller, unit, _text(param_type), external, dto_line)
    if model and not args:
        declaration, model_unit = model
        fields = _record_fields(declaration, model_unit) if declaration.type == "record_declaration" else _bean_fields(declaration)
        if accessor in fields:
            return {fields[accessor]}
    return None


def spring_fields(root, incoming, effect, dto, method, route, sources):
    """Return fields and the failed step, keeping deployments outside static evidence."""
    try:
        unit = _read_java(root, incoming["file"], sources)
        model = _read_java(root, dto["file"], sources) if dto else None
    except (ImportError, RuntimeError, ValueError):
        unit = model = None
    if unit is None:
        return None, incoming, "不能解析引用的 Java 服务端源码。"
    handler = _handler(unit, method, route, incoming["line"])
    if not handler:
        return None, incoming, "未取得唯一且同方法、同路径的 Spring 路由。"
    if dto and (model is None or dto["file"] == incoming["file"]):
        return None, dto, "独立 DTO 引用需要指向可解析的另一份 Java 源码。"
    fields = _returned_field(unit, *handler, effect["line"], model, dto["line"] if dto else None)
    if not fields:
        return None, effect, "未取得 @RequestBody 字段及其直接返回引用。"
    return fields, None, None
