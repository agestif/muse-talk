import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    // WAJIB sama dengan package AppLockPlugin.kt dan string registrasi Rust.
    namespace = "com.agestif.musetalk.applock"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    // BiometricPrompt + BiometricManager (sidik jari kuat saja).
    implementation("androidx.biometric:biometric:1.2.0-alpha05")
    // EncryptedSharedPreferences + MasterKey (penyimpanan materi kunci).
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation(project(":tauri-android"))
}
