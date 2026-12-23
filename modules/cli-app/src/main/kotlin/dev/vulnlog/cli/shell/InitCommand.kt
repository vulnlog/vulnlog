// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.parameters.options.convert
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.option
import dev.vulnlog.lib.app.InitOutcome
import dev.vulnlog.lib.app.InitRequest
import dev.vulnlog.lib.app.InitTemplate
import dev.vulnlog.lib.app.initDocument
import dev.vulnlog.lib.io.FileOutputOption
import dev.vulnlog.lib.io.writeOutput
import dev.vulnlog.lib.render.renderCreated
import dev.vulnlog.lib.render.renderInitFailure
import java.nio.file.Path
import kotlin.io.path.exists

private const val DEFAULT_FILE_NAME = "vulnlog.yaml"

class InitCommand(
    workingDirectory: Path = Path.of(""),
) : CliktCommand(name = "init") {
    override fun help(context: Context): String =
        "Creates a Vulnlog file with the required sections. " +
            "Project values you leave out become placeholders, or sample values with --demo."

    val organization: String? by option(
        "--org",
        "--organization",
        help = "Organization name for this Vulnlog project.",
    )
    val project: String? by option(
        "-n",
        "--name",
        help = "Name for this Vulnlog project.",
    )
    val author: String? by option(
        "-a",
        "--author",
        help = "Author name for this Vulnlog project.",
    )
    val output: FileOutputOption by option(
        "-o",
        "--output",
        help = "Output path for the generated file. Defaults to $DEFAULT_FILE_NAME. Use '-' for stdout.",
    ).convert { toOutputFileOption(it) }
        .default(FileOutputOption.File(workingDirectory.resolve(DEFAULT_FILE_NAME)))
    val force: Boolean by option(
        "--force",
        help = "Overwrite output file if it already exists.",
    ).flag(default = false)
    val demo: Boolean by option(
        "--demo",
        help = "Add sample releases and vulnerabilities to learn from.",
    ).flag(default = false)

    override fun run() {
        val file = (output as? FileOutputOption.File)?.path
        val request =
            InitRequest(
                organization = organization,
                name = project,
                author = author,
                targetExists = file?.exists() ?: false,
                force = force,
                template = if (demo) InitTemplate.DEMO else InitTemplate.MINIMAL,
            )

        when (val outcome = initDocument(request)) {
            is InitOutcome.Failed -> failWith(listOf(renderInitFailure(outcome, "$file", "--force")), exitCode(outcome))
            is InitOutcome.Created -> write(outcome)
        }
    }

    private fun write(created: InitOutcome.Created) {
        when (val target = output) {
            is FileOutputOption.File -> {
                writeOrFail(writeOutput(target.path, created.content))
                renderCreated(created, target.path.toString()).forEach(::echoMessage)
            }

            is FileOutputOption.Stdout -> echo(created.content, trailingNewline = false)
        }
    }
}
