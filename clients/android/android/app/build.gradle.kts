plugins {
    id("com.android.application")
    // Flutter 插件必须在 Android 和 Kotlin 插件之后应用。
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "com.zclip.zclip_android"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // 待发布前确认正式应用标识，参考 https://developer.android.com/studio/build/application-id.html。
        applicationId = "com.zclip.zclip_android"
        // 根据应用需求调整下面的构建配置。
        // 配置说明见 https://flutter.dev/to/review-gradle-config。
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        // 采用 pubspec.yaml 的版本号。拆分 APK 时，Flutter 自动加入
        // 1000 * ABI_VERSION，参考 https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions。
        // 如需直接使用 versionCode，可在构建时指定
        // -P force-version-code-ignoring-abi=true 参数。
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildTypes {
        release {
            // 待发布前配置正式签名。
            // 当前模板沿用调试签名，以支持 flutter run --release。
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
