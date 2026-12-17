// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.document.yaml

import tools.jackson.core.JsonParser
import tools.jackson.databind.DeserializationContext
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.ValueDeserializer
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.module.SimpleModule
import tools.jackson.module.kotlin.kotlinModule
import java.time.LocalDate
import java.time.format.DateTimeParseException

/** Jackson only binds DTOs to plain trees; snakeyaml-engine reads and writes the YAML itself. */
internal val dtoMapper: ObjectMapper by lazy {
    JsonMapper
        .builder()
        .addModule(kotlinModule())
        .addModule(SimpleModule().addDeserializer(LocalDate::class.java, StrictDateDeserializer))
        // Unknown properties usually mean a newer schema; dropping them would corrupt a canonical rewrite.
        .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
        .build()
}

/** Jackson's own deserializer moves 2026-02-30 to 2026-02-28 and reads 20260105 as a day count. */
private object StrictDateDeserializer : ValueDeserializer<LocalDate>() {
    override fun deserialize(
        parser: JsonParser,
        ctxt: DeserializationContext,
    ): LocalDate {
        val text = parser.string
        return try {
            LocalDate.parse(text)
        } catch (_: DateTimeParseException) {
            ctxt.reportInputMismatch(this, "Invalid date '%s', expected an existing date as YYYY-MM-DD", text)
        }
    }
}
