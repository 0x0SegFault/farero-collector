import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

// Release signing is read from keystore.properties (never committed; see docs/RELEASING.md).
val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "io.github.x0x0segfault.farero"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.x0x0segfault.farero"
        minSdk = 28
        targetSdk = 36
        versionCode = 14
        versionName = "0.5.0"
    }

    signingConfigs {
        if (keystoreProps.isNotEmpty()) {
            create("release") {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false // keep reproducible; revisit with a committed mapping
            // Reproducible builds (F-Droid): no git metadata in the APK.
            vcsInfo.include = false
            signingConfigs.findByName("release")?.let { signingConfig = it }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true; buildConfig = true }

    // CI runs full lint on every push. Skipping the release-time check keeps release builds
    // (and F-Droid build logs) free of lint's Kotlin 2.4 metadata notices until AGP 9.
    lint {
        checkReleaseBuilds = false
    }

    // F-Droid: do not embed the Google-signed dependency metadata blob.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    implementation(project(":shared"))

    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")

    // UI
    implementation(platform("androidx.compose:compose-bom:2025.01.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    // Small core icon set only. Not icons-extended: release is not minified (reproducible
    // builds), so the extended set would add many MB to the APK.
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.9.1")
    implementation("androidx.biometric:biometric:1.4.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")

    // Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")

    // Work + storage (encrypted store wiring comes next)
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    // sqlcipher-android (successor of android-database-sqlcipher): 16 KB page-aligned native
    // libs, needed on Android 15+ devices with 16 KB pages. Same SQLCipher 4 file format.
    implementation("net.zetetic:sqlcipher-android:4.21.0")
    implementation("androidx.sqlite:sqlite-ktx:2.7.0")

    // SIEM forwarder (no Google transitive deps)
    implementation("com.squareup.okhttp3:okhttp:4.12.1")

    // JVM unit tests: a local HTTPS server, and test certificates made at run time.
    testImplementation("junit:junit:4.13.2")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.1")
    testImplementation("com.squareup.okhttp3:okhttp-tls:4.12.1")
}
