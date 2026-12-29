// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.report

private const val ESC = "\u001B"
private const val BEL = "\u0007"

// A CSI sequence (Control Sequence Introducer) starts with ESC [. It styles text, moves the cursor or clears the
// screen.
private const val CSI = "\\[[0-?]*[ -/]*[@-~]"

// An OSC sequence (Operating System Command) starts with ESC ] and ends with BEL or ESC \. It sets the window title or
// turns text into a link.
private const val OSC = "\\][^$BEL$ESC]*(?:$BEL|$ESC\\\\)?"

private val escapeSequence = Regex("$ESC(?:$CSI|$OSC|.?)")
private val controlCharacter = Regex("[\u0000-\u0008\u000B-\u001F\u007F-\u009F]")

/** Text in a Vulnlog file could otherwise hide or restyle parts of the report in the terminal, or break the table. */
internal fun sanitize(text: String): String =
    text.replace("\r\n", "\n").replace(escapeSequence, "").replace(controlCharacter, "\uFFFD")
