-keep class io.sleepybishop.qlinqvpn.QlinqVpnNative { *; }
-keep class io.sleepybishop.qlinqvpn.QlinqVpnService {
    public boolean protect(int);
    public void onNativeState(int, java.lang.String);
}
