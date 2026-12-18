# Test a local Gradle plugin build

Publish the Gradle plugin to your local Maven repository as `0.20.0-SNAPSHOT`, then point a build at it with an init
script. The init script adds the local repository and overrides the plugin version, so you don't edit the project you
test in.

## 1. Publish the plugin

From the repository root, without the init script:

```terminal
./gradlew :gradle-plugin:publishToMavenLocal -PappVersion=0.20.0-SNAPSHOT
```

This writes the shaded plugin jar and the plugin marker to `~/.m2/repository/dev/vulnlog/`. The POM depends only on
`kotlin-stdlib`. After a code change, run the command again.

Don't pass the init script here. The root project of this repository applies the plugin itself, so on a first publish
the build would ask for a snapshot that doesn't exist yet.

## 2. Create the init script

Create it once, outside any project:

```terminal
mkdir -p ~/.gradle/init-scripts
cat > ~/.gradle/init-scripts/vulnlog-snapshot.init.gradle.kts <<'EOF'
val vulnlogPluginVersion = "0.20.0-SNAPSHOT"

beforeSettings {
    pluginManagement {
        repositories {
            mavenLocal()
            gradlePluginPortal()
        }
        resolutionStrategy {
            eachPlugin {
                if (requested.id.id == "dev.vulnlog.plugin") {
                    useVersion(vulnlogPluginVersion)
                }
            }
        }
    }
}
EOF
```

Keep it out of `~/.gradle/init.d/`. Gradle applies every script there to every build.

## 3. Use the snapshot in this repository

Pass the init script to any Gradle call:

```terminal
./gradlew --init-script ~/.gradle/init-scripts/vulnlog-snapshot.init.gradle.kts vulnlogValidate
```

Check which plugin version the build resolved:

```terminal
./gradlew --init-script ~/.gradle/init-scripts/vulnlog-snapshot.init.gradle.kts buildEnvironment | grep vulnlog
```

With the snapshot, `check` fails. Its task `checkVexDocuments` compares the generated OpenVEX documents, which tell
users' tools whether a release is affected by a vulnerability, with the committed ones in `.vex/`. The generated ones
name the plugin version in `tooling`, so they no longer match. Don't run `updateVexDocuments` with the snapshot, or the
committed files would name `0.20.0-SNAPSHOT`.

## 4. Use the snapshot in another project

Apply the plugin as usual. The init script sets the version, so a missing or older version in the `plugins` block
doesn't matter:

```kotlin
plugins {
    id("dev.vulnlog.plugin")
}

vulnlog {
    files = files.from("acme-shop.vl.yaml")
}
```

Run the project's own wrapper with the init script:

```terminal
./gradlew --init-script ~/.gradle/init-scripts/vulnlog-snapshot.init.gradle.kts vulnlogValidate
```

Without the init script, the project uses the version in its `plugins` block again. Without a version there, Gradle
reports that it can't find the plugin.

## 5. Clean up

Remove the snapshot from the local Maven repository:

```terminal
rm -rf ~/.m2/repository/dev/vulnlog/gradle-plugin/0.20.0-SNAPSHOT \
  ~/.m2/repository/dev/vulnlog/plugin/dev.vulnlog.plugin.gradle.plugin/0.20.0-SNAPSHOT
```

To test another version, change `-PappVersion` in step 1 and `vulnlogPluginVersion` in the init script.
