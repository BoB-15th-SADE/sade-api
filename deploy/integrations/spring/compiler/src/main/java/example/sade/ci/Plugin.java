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
import java.util.Map;
import java.util.TreeSet;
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

    private static final class Collector implements TaskListener {
        private final JavacTask task;
        private final Trees trees;
        private final Map<Path, Source> approved;
        private final Map<Path, String> approvedJars;
        private final Map<Path, String> matchedJars = new HashMap<>();
        private final Path output;
        private final boolean scoped;
        private final TreeSet<String> records = new TreeSet<>();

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
                if (event.getKind() == TaskEvent.Kind.ANALYZE) {
                    analyze(event);
                } else if (event.getKind() == TaskEvent.Kind.COMPILATION) {
                    String version = scoped ? "sade-javac-symbols-v2" : "sade-javac-symbols-v1";
                    Files.writeString(output, version + "\n" + String.join("\n", records) + "\n",
                            StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                }
            } catch (IOException error) {
                throw new UncheckedIOException(error);
            }
        }

        private void analyze(TaskEvent event) throws IOException {
            CompilationUnitTree unit = event.getCompilationUnit();
            var uri = unit.getSourceFile().toUri();
            if (!"file".equals(uri.getScheme())) {
                return;
            }
            Path path = Path.of(uri).toAbsolutePath().normalize();
            Source source = approved.get(path);
            // Do not open or resolve a path outside the allowlist.
            if (source == null || !path.toRealPath().equals(path)) {
                return;
            }
            String text = unit.getSourceFile().getCharContent(false).toString();
            if (!source.sha256.equals(hash(text.getBytes(StandardCharsets.UTF_8)))) {
                return;
            }
            TreePath type = trees.getPath(event.getTypeElement());
            if (type == null) {
                return;
            }
            records.add("F\t" + source.file + "\t" + source.sha256);
            var sourcePositions = trees.getSourcePositions();
            new TreePathScanner<Void, Void>() {
                @Override
                public Void visitMethodInvocation(MethodInvocationTree call, Void unused) {
                    if (call.getMethodSelect() instanceof MemberSelectTree select && inTrackedMethod()) {
                        recordCall(unit, text, source, getCurrentPath(), call, select);
                    }
                    return super.visitMethodInvocation(call, unused);
                }
                private boolean inTrackedMethod() {
                    for (TreePath p = getCurrentPath(); p != null; p = p.getParentPath()) {
                        if (p.getLeaf() instanceof MethodTree method) {
                            long start = sourcePositions.getStartPosition(unit, method);
                            if (start < 0 || !scoped) {
                                return start >= 0;
                            }
                            // Generated methods can reuse the annotation's position for both declaration and body.
                            return method.getReturnType() != null && method.getBody() != null
                                    && sourcePositions.getStartPosition(unit, method.getBody()) > start;
                        }
                    }
                    return !scoped;
                }
            }.scan(type, null);
        }

        private void recordCall(CompilationUnitTree unit, String text, Source source, TreePath path,
                                MethodInvocationTree call, MemberSelectTree select) {
            String name = select.getIdentifier().toString();
            var positions = trees.getSourcePositions();
            long start = scoped ? positions.getEndPosition(unit, select) - name.length()
                    : positions.getStartPosition(unit, call);
            if (start < 0 || start > text.length() || scoped && !text.startsWith(name, (int) start)) {
                if (scoped) records.add("U\t" + source.file);
                return;
            }
            long line = unit.getLineMap().getLineNumber(start);
            long beginning = unit.getLineMap().getStartPosition(line);
            if (beginning < 0 || beginning > start) {
                return;
            }
            int column = text.substring((int) beginning, (int) start).getBytes(StandardCharsets.UTF_8).length + 1;
            String location = String.join("\t", source.file, Long.toString(line), Integer.toString(column), source.sha256);
            var target = trees.getElement(path);
            var receiver = trees.getTypeMirror(new TreePath(new TreePath(path, select), select.getExpression()));
            if (!(target instanceof ExecutableElement method) || method.getModifiers().contains(Modifier.STATIC)
                    || !(method.getEnclosingElement() instanceof TypeElement owner)
                    || receiver == null || receiver.getKind() == TypeKind.ERROR) {
                if (scoped) records.add("O\t" + location + "\t" + name);
                return;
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
                    records.add(scoped ? "O\t" + location + "\t" + name : "U\t" + source.file);
                    return;
                }
                origin = "module";
            } else {
                var backingFile = task.getElements().getFileObjectOf(owner);
                String digest = backingFile == null ? null : approvedJarDigest(backingFile.toUri());
                if (digest == null) {
                    records.add(scoped ? "O\t" + location + "\t" + name : "U\t" + source.file);
                    return;
                }
                origin = "sha256:" + digest;
            }
            if (!binaryName.isEmpty()) {
                records.add(String.join("\t", "C", location, receiver.toString(), binaryName, signature, origin));
            }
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
