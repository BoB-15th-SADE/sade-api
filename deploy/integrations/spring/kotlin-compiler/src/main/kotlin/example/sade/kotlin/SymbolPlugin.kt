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
            val path = Path.of(file.fileEntry.name).toAbsolutePath().normalize()
            if (!path.startsWith(root)) continue
            val relative = root.relativize(path).toString().replace('\\', '/')
            val expected = approved[relative] ?: continue
            val bytes = Files.readAllBytes(path)
            require(sha256(bytes) == expected) { "SADE approved Kotlin source changed: $relative" }
            records += "F\t$relative\t$expected"
            val lines = bytes.toString(Charsets.UTF_8).lines()
            file.acceptChildrenVoid(object : IrElementVisitorVoid {
                override fun visitElement(element: IrElement) { element.acceptChildrenVoid(this) }

                override fun visitCall(expression: IrCall) {
                    val target = expression.symbol.owner
                    val owner = target.parentClassOrNull?.fqNameWhenAvailable?.asString()
                    val name = target.name.asString()
                    val origin = when {
                        owner == null -> null
                        owner in localOwners -> "module"
                        jars[owner]?.size == 1 -> "sha256:${jars[owner]!!.single()}"
                        else -> null
                    }
                    if (origin != null && expression.startOffset >= 0 && name.matches(Regex("[A-Za-z_][A-Za-z_0-9]*"))) {
                        val line = file.fileEntry.getLineNumber(expression.startOffset)
                        val sourceLine = lines.getOrNull(line)
                        val call = sourceLine?.let { source ->
                            Regex("(?<![A-Za-z_0-9])(?:[A-Za-z_][A-Za-z_0-9]*\\.)*${Regex.escape(name)}\\s*\\(")
                                .findAll(source).toList().singleOrNull()
                        }
                        if (call != null) {
                            val column = sourceLine.substring(0, call.range.first).toByteArray().size + 1
                            val signature = "$name(${target.valueParameters.joinToString(",") { typeName(it.type) }}):${typeName(target.returnType)}"
                            records += listOf("C", relative, line + 1, column, expected, owner, owner, signature, origin)
                                .joinToString("\t")
                        }
                    }
                    super.visitCall(expression)
                }
            })
        }
        Files.createDirectories(report.toAbsolutePath().parent)
        Files.writeString(report, "sade-kotlin-symbols-v1\n" + records.joinToString("\n") + "\n",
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
