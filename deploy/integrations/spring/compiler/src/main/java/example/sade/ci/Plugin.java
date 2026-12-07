package example.sade.ci;

import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.TaskEvent;
import com.sun.source.util.TaskListener;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;

import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.TypeKind;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

public final class Plugin implements com.sun.source.util.Plugin {
    @Override
    public String getName() {
        return "SadeCiSymbols";
    }

    @Override
    public void init(JavacTask task, String... args) {
        boolean scoped = args.length == 4 && args[3].equals("module-jvm-main-v1");
        if (args.length != 3 && !scoped) {
            throw new IllegalArgumentException("SadeCiSymbols requires root, approved TSV, output, and optional module scope");
        }
        try {
            Path root = Path.of(args[0]).toRealPath();
            Map<Path, Source> approved = new HashMap<>();
            Map<Path, String> approvedJars = new HashMap<>();
            for (String row : Files.readAllLines(Path.of(args[1]), StandardCharsets.UTF_8)) {
                String[] fields = row.split("\t", -1);
                if (fields.length == 3 && fields[0].equals("jar") && fields[2].matches("[a-f0-9]{64}")) {
                    Path jar = Path.of(fields[1]);
                    if (!jar.isAbsolute() || !jar.equals(jar.normalize()) || !fields[1].endsWith(".jar")
                            || approvedJars.putIfAbsent(jar, fields[2]) != null) {
                        throw new IllegalArgumentException("Invalid approved JAR path");
                    }
                    continue;
                }
                if (fields.length != 2 || !fields[1].matches("[a-f0-9]{64}") || fields[0].contains("\\")) {
                    throw new IllegalArgumentException("Invalid approved source");
                }
                Path relative = Path.of(fields[0]);
                Path path = root.resolve(relative).normalize();
                if (relative.isAbsolute() || !path.startsWith(root) || !fields[0].endsWith(".java")
                        || !root.relativize(path).toString().replace('\\', '/').equals(fields[0])
                        || approved.putIfAbsent(path, new Source(fields[0], fields[1])) != null) {
                    throw new IllegalArgumentException("Invalid approved source path");
                }
            }
            task.addTaskListener(new Collector(task, approved, approvedJars, Path.of(args[2]), scoped));
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
    }

    private record Source(String file, String sha256) {}

    private record CallSite(String name, long offset) {}

    private static final class Collector implements TaskListener {
        private final JavacTask task;
        private final Trees trees;
        private final Map<Path, Source> approved;
        private final Map<Path, String> approvedJars;
        private final Map<Path, String> matchedJars = new HashMap<>();
        private final Path output;
        private final boolean scoped;
        private final TreeSet<String> records = new TreeSet<>();
        private final Map<Source, Map<MethodInvocationTree, CallSite>> pendingCalls = new HashMap<>();

        Collector(JavacTask task, Map<Path, Source> approved, Map<Path, String> approvedJars, Path output,
                  boolean scoped) {
            this.task = task;
            this.trees = Trees.instance(task);
            this.approved = approved;
            this.approvedJars = approvedJars;
            this.output = output;
            this.scoped = scoped;
        }

        @Override
        public void finished(TaskEvent event) {
            try {
                if (scoped && event.getKind() == TaskEvent.Kind.PARSE) {
                    indexOriginalCalls(event.getCompilationUnit());
                } else if (event.getKind() == TaskEvent.Kind.ANALYZE) {
                    analyze(event);
                } else if (event.getKind() == TaskEvent.Kind.COMPILATION) {
                    pendingCalls.forEach((source, calls) -> {
                        if (!calls.isEmpty()) records.add("U\t" + source.file);
                    });
                    String version = scoped ? "sade-javac-symbols-v2" : "sade-javac-symbols-v1";
                    Files.writeString(output, version + "\n" + String.join("\n", records) + "\n",
                            StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                }
            } catch (IOException error) {
                throw new UncheckedIOException(error);
            }
        }

        private Source approvedSource(CompilationUnitTree unit) throws IOException {
            var uri = unit.getSourceFile().toUri();
            if (!"file".equals(uri.getScheme())) {
                return null;
            }
            Path path = Path.of(uri).toAbsolutePath().normalize();
            Source source = approved.get(path);
            // Do not open or resolve a path outside the allowlist.
            return source != null && path.toRealPath().equals(path) ? source : null;
        }

        private String approvedText(CompilationUnitTree unit, Source source) throws IOException {
            String text = unit.getSourceFile().getCharContent(false).toString();
            return source.sha256.equals(hash(text.getBytes(StandardCharsets.UTF_8))) ? text : null;
        }

        private void indexOriginalCalls(CompilationUnitTree unit) throws IOException {
            Source source = approvedSource(unit);
            if (source == null || approvedText(unit, source) == null) {
                return;
            }
            // Annotation processors can copy source positions onto generated nodes. Keep the original tree identity.
            Map<MethodInvocationTree, CallSite> calls = new IdentityHashMap<>();
            pendingCalls.put(source, calls);
            scanCalls(new TreePath(unit), (path, select) -> {
                if (inTrackedMethod(unit, path)) {
                    String name = select.getIdentifier().toString();
                    long offset = trees.getSourcePositions().getEndPosition(unit, select) - name.length();
                    calls.put((MethodInvocationTree) path.getLeaf(), new CallSite(name, offset));
                }
            });
        }

        private void analyze(TaskEvent event) throws IOException {
            CompilationUnitTree unit = event.getCompilationUnit();
            Source source = approvedSource(unit);
            if (source == null) {
                return;
            }
            String text = approvedText(unit, source);
            TreePath type = trees.getPath(event.getTypeElement());
            if (text == null || type == null) {
                return;
            }
            records.add("F\t" + source.file + "\t" + source.sha256);
            if (!scoped) {
                scanCalls(type, (path, select) -> {
                    if (inTrackedMethod(unit, path)) {
                        long offset = trees.getSourcePositions().getStartPosition(unit, path.getLeaf());
                        recordCall(unit, text, source, path, select, offset);
                    }
                });
                return;
            }
            Map<MethodInvocationTree, CallSite> calls = pendingCalls.get(source);
            if (calls == null) {
                records.add("U\t" + source.file);
                return;
            }
            scanCalls(type, (path, select) -> {
                var call = (MethodInvocationTree) path.getLeaf();
                CallSite original = calls.get(call);
                if (original != null && select.getIdentifier().contentEquals(original.name)
                        && recordCall(unit, text, source, path, select, original.offset)) {
                    calls.remove(call);
                }
            });
        }

        private void scanCalls(TreePath root, BiConsumer<TreePath, MemberSelectTree> visitor) {
            new TreePathScanner<Void, Void>() {
                @Override
                public Void visitMethodInvocation(MethodInvocationTree call, Void unused) {
                    if (call.getMethodSelect() instanceof MemberSelectTree select) {
                        visitor.accept(getCurrentPath(), select);
                    }
                    return super.visitMethodInvocation(call, unused);
                }
            }.scan(root, null);
        }

        private boolean inTrackedMethod(CompilationUnitTree unit, TreePath path) {
            var positions = trees.getSourcePositions();
            for (TreePath parent = path; parent != null; parent = parent.getParentPath()) {
                if (parent.getLeaf() instanceof MethodTree method) {
                    long start = positions.getStartPosition(unit, method);
                    return start >= 0 && (!scoped || method.getReturnType() != null && method.getBody() != null
                            && positions.getStartPosition(unit, method.getBody()) > start);
                }
            }
            return !scoped;
        }

        private boolean recordCall(CompilationUnitTree unit, String text, Source source, TreePath path,
                                   MemberSelectTree select, long start) {
            String name = select.getIdentifier().toString();
            if (start < 0 || start > text.length() || scoped && !text.startsWith(name, (int) start)) {
                return false;
            }
            long line = unit.getLineMap().getLineNumber(start);
            long beginning = unit.getLineMap().getStartPosition(line);
            if (beginning < 0 || beginning > start) {
                return false;
            }
            int column = text.substring((int) beginning, (int) start).getBytes(StandardCharsets.UTF_8).length + 1;
            String location = String.join("\t", source.file, Long.toString(line), Integer.toString(column), source.sha256);
            var target = trees.getElement(path);
            var receiver = trees.getTypeMirror(new TreePath(new TreePath(path, select), select.getExpression()));
            if (!(target instanceof ExecutableElement method) || method.getModifiers().contains(Modifier.STATIC)
                    || !(method.getEnclosingElement() instanceof TypeElement owner)
                    || receiver == null || receiver.getKind() == TypeKind.ERROR) {
                return observeCall(location, name);
            }
            String signature = method.getSimpleName() + "(" + method.getParameters().stream()
                    .map(p -> task.getTypes().erasure(p.asType()).toString())
                    .collect(Collectors.joining(",")) + "):" + task.getTypes().erasure(method.getReturnType());
            String binaryName = task.getElements().getBinaryName(owner).toString();
            TreePath declaration = trees.getPath(method);
            String origin;
            if (declaration != null) {
                var uri = declaration.getCompilationUnit().getSourceFile().toUri();
                if (!"file".equals(uri.getScheme())
                        || !approved.containsKey(Path.of(uri).toAbsolutePath().normalize())) {
                    if (!scoped) records.add("U\t" + source.file);
                    return observeCall(location, name);
                }
                origin = "module";
            } else {
                var backingFile = task.getElements().getFileObjectOf(owner);
                String digest = backingFile == null ? null : approvedJarDigest(backingFile.toUri());
                if (digest == null) {
                    if (!scoped) records.add("U\t" + source.file);
                    return observeCall(location, name);
                }
                origin = "sha256:" + digest;
            }
            if (binaryName.isEmpty()) {
                return observeCall(location, name);
            }
            records.add(String.join("\t", "C", location, receiver.toString(), binaryName, signature, origin));
            return true;
        }

        private boolean observeCall(String location, String name) {
            if (scoped) records.add("O\t" + location + "\t" + name);
            return scoped;
        }

        private String approvedJarDigest(URI uri) {
            String location = uri.getRawSchemeSpecificPart();
            int boundary = location.indexOf("!/");
            if (!"jar".equals(uri.getScheme()) || boundary < 0 || !location.startsWith("file:")) {
                return null;
            }
            Path path = Path.of(URI.create(location.substring(0, boundary))).toAbsolutePath().normalize();
            String expected = approvedJars.get(path);
            if (expected == null) {
                return null;
            }
            return matchedJars.computeIfAbsent(path, selected -> {
                try {
                    if (!selected.equals(selected.toRealPath())) {
                        return "";
                    }
                    MessageDigest digest = MessageDigest.getInstance("SHA-256");
                    try (var stream = Files.newInputStream(selected)) {
                        byte[] buffer = new byte[65536];
                        for (int n; (n = stream.read(buffer)) != -1;) {
                            digest.update(buffer, 0, n);
                        }
                    }
                    return expected.equals(HexFormat.of().formatHex(digest.digest())) ? expected : "";
                } catch (IOException | NoSuchAlgorithmException error) {
                    return "";
                }
            }).isEmpty() ? null : expected;
        }

        private static String hash(byte[] bytes) {
            try {
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            } catch (NoSuchAlgorithmException error) {
                throw new IllegalStateException(error);
            }
        }
    }
}
