package org.nyarl.room;

final class Bridge {
    static { System.loadLibrary("nyarl"); }
    interface Sink { void event(String json, byte[] file); }
    static native boolean configure(String directory, byte[] key);
    static native String rooms();
    static native boolean forgetLocal(String room);
    static native long open();
    static native String run(long session, String mode, String value, String pin, Sink sink);
    static native boolean send(long session, int kind, String text, byte[] file);
    static native void close(long session);
    private Bridge() {}
}
