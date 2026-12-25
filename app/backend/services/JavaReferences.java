import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.element.*;
import javax.tools.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

// Reads source and class signatures only. Annotation processors and compilation are disabled.
class JavaReferences {
    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]);
        var files = Files.readAllLines(Path.of(args[1]));
        var compiler = ToolProvider.getSystemJavaCompiler();
        int[] errors = {0};
        try (var manager = compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, manager,
                diagnostic -> { if (diagnostic.getKind() == Diagnostic.Kind.ERROR) errors[0]++; },
                List.of("-proc:none", "-implicit:none", "-classpath", args[2], "-sourcepath", args[3]),
                null, manager.getJavaFileObjectsFromStrings(files));
            var units = new ArrayList<CompilationUnitTree>();
            task.parse().forEach(units::add);
            task.analyze();
            var trees = Trees.instance(task);
            int[] count = {0};
            for (var unit : units) {
                var file = root.relativize(Path.of(unit.getSourceFile().toUri())).toString();
                new TreePathScanner<Void, Void>() {
                    void record() {
                        var element = trees.getElement(getCurrentPath());
                        if (!(element instanceof ExecutableElement method)
                            || !(method.getEnclosingElement() instanceof TypeElement owner)) return;
                        var path = getCurrentPath().getParentPath();
                        while (path != null && !(path.getLeaf() instanceof MethodTree)) path = path.getParentPath();
                        if (path == null || !(trees.getElement(path) instanceof ExecutableElement caller)) return;
                        long pos = trees.getSourcePositions().getStartPosition(unit, getCurrentPath().getLeaf());
                        if (pos < 0 || ++count[0] > 30000) return;
                        var name = owner.getQualifiedName().toString();
                        System.out.println(String.join("\t", file, String.valueOf(unit.getLineMap().getLineNumber(pos)),
                            caller.getEnclosingElement()+"#"+caller, name+"#"+method,
                            task.getElements().getBinaryName(owner).toString(), trees.getPath(owner)==null?"binary":"source"));
                    }
                    public Void visitMethodInvocation(MethodInvocationTree t, Void v) { record(); return super.visitMethodInvocation(t,v); }
                    public Void visitNewClass(NewClassTree t, Void v) { record(); return super.visitNewClass(t,v); }
                }.scan(unit, null);
            }
            System.out.println("STATUS\t"+errors[0]+"\t"+count[0]);
        }
    }
}

