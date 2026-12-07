// AR-X NEXUS — Android agent (Nexus Agent). Kotlin, minSdk 26, targetSdk 35.
plugins {
    id("com.android.application") version "8.7.0"
    id("org.jetbrains.kotlin.android") version "2.0.20"
}

android {
    namespace = "com.arx.nexus"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.arx.nexus"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")           // WebSocket client (Apache-2.0)
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.0.20")
    // WebRTC for screen streaming (BSD-3, maintained fork — see docs/research/REPORT.md)
    implementation("io.getstream:stream-webrtc-android:1.3.10")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.security:security-crypto:1.1.0-alpha06") // EncryptedSharedPreferences (Keystore)
}
