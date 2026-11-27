plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.compose.compiler)
}

android {
  namespace = "io.sleepybishop.qlinqvpn"
  compileSdk = 36

  defaultConfig {
    applicationId = "io.sleepybishop.qlinqvpn"
    minSdk = 26
    targetSdk = 36
    versionCode = (project.findProperty("versionCode") as String?)?.toInt() ?: 1
    versionName = (project.findProperty("versionName") as String?) ?: "1.0.0"

    ndk {
      (project.findProperty("abi") as String?)?.split(",")?.let { abiFilters.addAll(it) }
    }

    externalNativeBuild {
      cmake {
        arguments += "-DANDROID_STL=c++_shared"
      }
    }
  }

  externalNativeBuild {
    cmake {
      path = file("src/main/cpp/CMakeLists.txt")
      version = "3.22.1"
    }
  }

  signingConfigs {
    create("release") {
      val ksPath = System.getenv("QLINQ_VPN_KEYSTORE_PATH")
      val ksPass = System.getenv("QLINQ_VPN_KEYSTORE_PASSWORD")
      val ksAlias = System.getenv("QLINQ_VPN_KEY_ALIAS")
      if (ksPath != null && ksPass != null && ksAlias != null) {
        storeFile = file(ksPath)
        storePassword = ksPass
        keyAlias = ksAlias
        keyPassword = System.getenv("QLINQ_VPN_KEY_PASSWORD") ?: ksPass
      }
    }
  }

  buildTypes {
    release {
      isMinifyEnabled = false
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      // leave release unsigned without credentials; never fall back to debug key
      signingConfig = if (
        System.getenv("QLINQ_VPN_KEYSTORE_PATH") != null &&
        System.getenv("QLINQ_VPN_KEYSTORE_PASSWORD") != null &&
        System.getenv("QLINQ_VPN_KEY_ALIAS") != null
      ) signingConfigs.getByName("release") else null
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  buildFeatures {
    compose = true
    prefab = true
    buildConfig = true
  }
}

kotlin {
  jvmToolchain(17)
}

dependencies {
  val composeBom = platform(libs.androidx.compose.bom)
  implementation(composeBom)

  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.ndk.openssl)

  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.compose.material3)
  debugImplementation(libs.androidx.compose.ui.tooling)
}
