package example.sade.kotlin

import org.jetbrains.kotlin.backend.common.extensions.IrGenerationExtension
import org.jetbrains.kotlin.backend.common.extensions.IrPluginContext
import org.jetbrains.kotlin.compiler.plugin.AbstractCliOption
import org.jetbrains.kotlin.compiler.plugin.CliOption
import org.jetbrains.kotlin.compiler.plugin.CommandLineProcessor
import org.jetbrains.kotlin.compiler.plugin.CompilerPluginRegistrar
import org.jetbrains.kotlin.config.CompilerConfiguration
import org.jetbrains.kotlin.config.CompilerConfigurationKey
import org.jetbrains.kotlin.ir.IrElement
import org.jetbrains.kotlin.ir.declarations.IrClass
import org.jetbrains.kotlin.ir.declarations.IrFile
import org.jetbrains.kotlin.ir.declarations.IrVariable
import org.jetbrains.kotlin.ir.declarations.IrModuleFragment
import org.jetbrains.kotlin.ir.expressions.IrCall
import org.jetbrains.kotlin.ir.types.classOrNull
import org.jetbrains.kotlin.ir.types.IrType
import org.jetbrains.kotlin.ir.util.fqNameWhenAvailable
import org.jetbrains.kotlin.ir.util.parentClassOrNull
import org.jetbrains.kotlin.ir.visitors.IrElementVisitorVoid
import org.jetbrains.kotlin.ir.visitors.acceptChildrenVoid
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.text.Normalizer
import java.util.zip.ZipFile

private val ROOT = CompilerConfigurationKey<String>("SADE Kotlin source root")
private val POLICY = CompilerConfigurationKey<String>("SADE approved sources")
private val REPORT = CompilerConfigurationKey<String>("SADE Kotlin symbol report")

class SymbolOptions : CommandLineProcessor {
    override val pluginId = "sade.kotlin.symbols"
    override val pluginOptions = listOf(
        CliOption("root", "path", "Repository module root", required = true, allowMultipleOccurrences = false),
        CliOption("policy", "path", "Approved sources TSV", required = true, allowMultipleOccurrences = false),
        CliOption("report", "path", "Fresh report output", required = true, allowMultipleOccurrences = false),
    )

    override fun processOption(option: AbstractCliOption, value: String, configuration: CompilerConfiguration) {
        configuration.put(when (option.optionName) {
            "root" -> ROOT
            "policy" -> POLICY
            "report" -> REPORT
            else -> error("Unknown SADE option: ${option.optionName}")
        }, value)
    }
}

class SymbolRegistrar : CompilerPluginRegistrar() {
    override val supportsK2 = true

    override fun ExtensionStorage.registerExtensions(configuration: CompilerConfiguration) {
        IrGenerationExtension.registerExtension(SymbolCollector(
            configuration.get(ROOT) ?: error("SADE root missing"),
            configuration.get(POLICY) ?: error("SADE policy missing"),
            configuration.get(REPORT) ?: error("SADE report missing"),
        ))
    }
}

private class SymbolCollector(rootText: String, policyText: String, reportText: String) : IrGenerationExtension {
    private val root = Path.of(rootText).toRealPath()
    private val report = Path.of(reportText)
    private val approved = mutableMapOf<String, String>()
    private val javaOwners = mutableSetOf<String>()
    private val jars = mutableMapOf<String, MutableSet<String>>()

    init {
        for (row in Files.readAllLines(Path.of(policyText))) {
            val fields = row.split('\t')
            if (fields.size == 2 && fields[0].endsWith(".kt") && fields[1].matches(Regex("[a-f0-9]{64}"))) {
                require(root.resolve(fields[0]).toRealPath().startsWith(root))
                require(approved.putIfAbsent(fields[0], fields[1]) == null)
            } else if (fields.size == 2 && fields[0].endsWith(".java") && fields[1].matches(Regex("[a-f0-9]{64}"))) {
                val path = root.resolve(fields[0]).toRealPath()
                require(path.startsWith(root) && sha256(Files.readAllBytes(path)) == fields[1])
                val owner = fields[0].substringAfter("src/main/java/", "")
                    .removeSuffix(".java").replace('/', '.')
                if (owner.isNotEmpty()) javaOwners.add(owner)
            } else if (fields.size == 3 && fields[0] == "jar" && fields[2].matches(Regex("[a-f0-9]{64}"))) {
                val jar = Path.of(fields[1])
                require(jar.isAbsolute && Files.isRegularFile(jar) && sha256(Files.readAllBytes(jar)) == fields[2])
                ZipFile(jar.toFile()).use { zip ->
                    val entries = zip.entries().asSequence().map { it.name }.toList()
                    require(entries.size == entries.toSet().size && entries.none { it.startsWith("META-INF/versions/") })
                    entries.filter { it.endsWith(".class") && !it.startsWith("META-INF/") }.forEach { entry ->
                        jars.getOrPut(entry.removeSuffix(".class").replace('/', '.')) { mutableSetOf() }.add(fields[2])
                    }
                }
            }
        }
    }

    override fun generate(moduleFragment: IrModuleFragment, pluginContext: IrPluginContext) {
        val localOwners = javaOwners.toMutableSet()
        moduleFragment.files.forEach { file ->
            val facade = file.fileEntry.name.substringAfterLast('/').substringBeforeLast('.')
                .replaceFirstChar { it.uppercase() } + "Kt"
            localOwners.add("${file.packageFqName.asString()}.$facade".removePrefix("."))
            file.acceptChildrenVoid(object : IrElementVisitorVoid {
                override fun visitElement(element: IrElement) { element.acceptChildrenVoid(this) }
                override fun visitClass(declaration: IrClass) {
                    declaration.fqNameWhenAvailable?.asString()?.let(localOwners::add)
                    super.visitClass(declaration)
                }
            })
        }
        val records = mutableListOf<String>()
        for (file in moduleFragment.files) {
            val reported = Path.of(file.fileEntry.name)
            val path = (if (reported.isAbsolute) reported else root.resolve(reported)).toRealPath()
            val normalizedRoot = Path.of(Normalizer.normalize(root.toString(), Normalizer.Form.NFC))
            val normalizedPath = Path.of(Normalizer.normalize(path.toString(), Normalizer.Form.NFC))
            if (!normalizedPath.startsWith(normalizedRoot)) continue
            val relative = normalizedRoot.relativize(normalizedPath).toString().replace('\\', '/')
            val expected = approved[relative] ?: continue
            val bytes = Files.readAllBytes(path)
            require(sha256(bytes) == expected) { "SADE approved Kotlin source changed: $relative" }
            records += "F\t$relative\t$expected"
            val source = bytes.toString(Charsets.UTF_8)
            val lines = source.lines()
            val lineStarts = mutableListOf(0)
            source.forEachIndexed { index, c -> if (c == '\n') lineStarts.add(index + 1) }
            fun position(start: Int, end: Int, line: Int, pattern: Regex, group: Int = 0): Int? {
                val written = lines.getOrNull(line) ?: return null
                val lineStart = lineStarts.getOrNull(line) ?: return null
                val match = pattern.findAll(written).filter {
                    val from = lineStart + it.range.first
                    val to = lineStart + it.range.last + 1
                    from < end && to > start
                }.minByOrNull { kotlin.math.abs(lineStart + it.range.first - start) } ?: return null
                val offset = if (group == 0) match.range.first else match.groups[group]?.range?.first ?: return null
                return written.substring(0, offset).toByteArray(Charsets.UTF_8).size + 1
            }
            file.acceptChildrenVoid(object : IrElementVisitorVoid {
                override fun visitElement(element: IrElement) { element.acceptChildrenVoid(this) }

                override fun visitVariable(declaration: IrVariable) {
                    val name = declaration.name.asString()
                    val type = typeName(declaration.type)
                    if (declaration.startOffset >= 0 && name.matches(Regex("[A-Za-z_][A-Za-z_0-9]*"))
                            && type != "java.lang.Object") {
                        val line = file.fileEntry.getLineNumber(declaration.startOffset)
                        val column = position(declaration.startOffset, declaration.endOffset, line,
                            Regex("\\b(?:val|var)\\s+(${Regex.escape(name)})\\b"), group = 1)
                        if (column != null) {
                            records += listOf("T", relative, line + 1, column, expected, name, type)
                                .joinToString("\t")
                        }
                    }
                    super.visitVariable(declaration)
                }

                override fun visitCall(expression: IrCall) {
                    val target = expression.symbol.owner
                    val parentFile = target.parent as? IrFile
                    val owner = target.parentClassOrNull?.fqNameWhenAvailable?.asString() ?: parentFile?.let {
                        val facade = it.fileEntry.name.substringAfterLast('/').substringBeforeLast('.')
                            .replaceFirstChar { c -> c.uppercase() } + "Kt"
                        "${it.packageFqName.asString()}.$facade".removePrefix(".")
                    }
                    val name = target.name.asString()
                    val origin = when {
                        owner == null -> null
                        owner in localOwners -> "module"
                        jars[owner]?.size == 1 -> "sha256:${jars[owner]!!.single()}"
                        else -> null
                    }
                    if (origin != null && expression.startOffset >= 0 && name.matches(Regex("[A-Za-z_][A-Za-z_0-9]*"))) {
                        val line = file.fileEntry.getLineNumber(expression.startOffset)
                        val column = position(expression.startOffset, expression.endOffset, line,
                            Regex("(?<![A-Za-z_0-9])(?:[A-Za-z_][A-Za-z_0-9]*\\.)*${Regex.escape(name)}\\s*\\("))
                        if (column != null) {
                            val signature = "$name(${target.valueParameters.joinToString(",") { typeName(it.type) }}):${typeName(target.returnType)}"
                            val receiver = expression.dispatchReceiver?.type ?: expression.extensionReceiver?.type
                            records += listOf("C", relative, line + 1, column, expected,
                                receiver?.let(::typeName) ?: owner, owner, signature, origin)
                                .joinToString("\t")
                        }
                    }
                    super.visitCall(expression)
                }
            })
        }
        Files.createDirectories(report.toAbsolutePath().parent)
        Files.writeString(report, "sade-kotlin-symbols-v2\n" + records.joinToString("\n") + "\n",
            StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
    }
}

private fun typeName(type: IrType): String {
    val name = type.classOrNull?.owner?.fqNameWhenAvailable?.asString() ?: return "java.lang.Object"
    return when (name) {
        "kotlin.String" -> "java.lang.String"
        "kotlin.Unit" -> "void"
        "kotlin.Any" -> "java.lang.Object"
        "kotlin.Int" -> "java.lang.Integer"
        "kotlin.Long" -> "java.lang.Long"
        "kotlin.Boolean" -> "java.lang.Boolean"
        else -> name
    }
}

private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it) }
