package test.mynthe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 只有开关的 VPN，给模拟器上的测试用。
 *
 * 电脑那头连进来一行一行地说：`{` 开头的原样交给核心，别的是这里自己的命令。
 * 核心说的每一条也一行一行送回去。界面没开、由系统拉起时，照上次存好的那一串自己开。
 */
public final class Tunnel extends VpnService {
    static {
        System.loadLibrary("mynthe");
        System.loadLibrary("glue");
    }

    static native long open(Tunnel me);
    static native int tell(long core, byte[] text);
    static native void close(long core);

    /** 电脑那头用广播把服务叫起来。 */
    public static final class Start extends BroadcastReceiver {
        @Override public void onReceive(Context at, Intent what) {
            at.startForegroundService(new Intent(at, Tunnel.class));
        }
    }

    /** 打开“始终开启”和“锁定”要有这个身份。 */
    public static final class Admin extends DeviceAdminReceiver {}

    private final Object turn = new Object();
    private long core;
    private volatile boolean up;
    /** 保护套接字时怎么答：照实（空的），或者写死。 */
    private volatile Integer answer;
    private volatile OutputStream to;
    private final Map<Network, String> networks = new LinkedHashMap<>();
    private long updates;

    @Override public void onCreate() {
        NotificationManager shade = getSystemService(NotificationManager.class);
        shade.createNotificationChannel(new NotificationChannel("a", "a", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, "a").setSmallIcon(android.R.drawable.ic_lock_lock).build());
        new Thread(this::listen, "test-listen").start();
        NetworkRequest real = new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
        getSystemService(ConnectivityManager.class).registerNetworkCallback(real, new ConnectivityManager.NetworkCallback() {
            @Override public void onLinkPropertiesChanged(Network network, LinkProperties link) {
                StringBuilder found = new StringBuilder();
                for (InetAddress at : link.getDnsServers()) {
                    found.append(found.length() == 0 ? "" : ",").append('"').append(at.getHostAddress().replaceAll("%.*", "")).append('"');
                }
                networks.put(network, found.toString());
                moved();
            }
            @Override public void onLost(Network network) {
                networks.remove(network);
                moved();
            }
        });
    }

    /** 现在是什么网络，告诉核心。系统自己用哪个，就说哪个。 */
    private void moved() {
        synchronized (turn) {
            if (core == 0) return;
            Network now = null;
            for (Network network : networks.keySet()) now = network;
            ConnectivityManager all = getSystemService(ConnectivityManager.class);
            NetworkCapabilities can = now == null ? null : all.getNetworkCapabilities(now);
            String kind = now == null ? "none" : can != null && can.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "wifi" : "cellular";
            if (now != null && up) setUnderlyingNetworks(new Network[] {now});
            give("{\"jsonrpc\":\"2.0\",\"id\":" + (900000 + ++updates) + ",\"method\":\"network.update\",\"params\":{\"kind\":\"" + kind
                + "\",\"id\":\"" + now + "\",\"resolvers\":[" + (now == null ? "" : networks.get(now)) + "]}}");
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        // 系统自己拉起来的（始终开启），没有电脑那头，照存好的开。
        boolean alone = intent == null || VpnService.SERVICE_INTERFACE.equals(intent.getAction());
        File saved = new File(getFilesDir(), "alone");
        if (alone && saved.exists()) {
            try {
                for (String line : Files.readAllLines(saved.toPath())) answer(line);
            } catch (Exception e) {
                say(e.toString().getBytes(StandardCharsets.UTF_8));
            }
        }
        return START_STICKY;
    }

    @Override public void onRevoke() {
        synchronized (turn) {
            up = false;
            if (core != 0) give("{\"jsonrpc\":\"2.0\",\"id\":899999,\"method\":\"card.detach\",\"params\":{}}");
        }
        say("revoked".getBytes(StandardCharsets.UTF_8));
    }

    private void listen() {
        try (LocalServerSocket door = new LocalServerSocket("mynthe-test")) {
            while (true) {
                try (LocalSocket one = door.accept()) {
                    to = one.getOutputStream();
                    BufferedReader lines = new BufferedReader(new InputStreamReader(one.getInputStream(), StandardCharsets.UTF_8));
                    for (String line; (line = lines.readLine()) != null; ) {
                        String said = answer(line);
                        if (said != null) say(("=" + said).getBytes(StandardCharsets.UTF_8));
                    }
                } catch (Exception e) {
                    to = null;
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private int give(String text) {
        return tell(core, text.getBytes(StandardCharsets.UTF_8));
    }

    /** 做一件事，回一句。交给核心的不回，核心自己会说。 */
    private String answer(String line) throws Exception {
        synchronized (turn) {
            if (line.startsWith("{")) {
                int bad = core == 0 ? 3 : give(line.replace("$HOME", getFilesDir().getPath()));
                return bad == 0 ? null : "tell " + bad;
            }
            String[] words = line.split(" ");
            switch (words[0]) {
                case "open":
                    if (core == 0) core = open(this);
                    return core == 0 ? "没造出来" : "ok";
                case "net":
                    moved();
                    return "ok";
                case "close":
                    long old = core;
                    core = 0;
                    up = false;
                    if (old != 0) close(old);
                    return "ok";
                case "vpn":
                    return "" + vpn(line.contains("6"), line.contains("shell"));
                case "attach":
                    // 界面没开时用：建好网卡，直接交给核心。
                    give("{\"jsonrpc\":\"2.0\",\"id\":800000,\"method\":\"card.attach\",\"params\":{\"fd\":" + vpn(false, false)
                        + ",\"close\":true,\"mtu\":9000,\"addresses\":[\"10.117.0.1/30\"],\"dns\":[\"10.117.0.2\"]}}");
                    return "ok";
                case "guard":
                    answer = words[1].equals("real") ? null : Integer.valueOf(words[1]);
                    return "ok";
                case "count":
                    return new File("/proc/self/fd").list().length + " " + new File("/proc/self/task").list().length;
                case "always":
                    getSystemService(DevicePolicyManager.class).setAlwaysOnVpnPackage(
                        new ComponentName(this, Admin.class), words[1].equals("on") ? getPackageName() : null, true);
                    return "ok";
                case "alone":
                    // 后面跟着的每一段是一行，用制表符隔开。
                    Files.write(new File(getFilesDir(), "alone").toPath(), line.substring(6).replace('\t', '\n').getBytes(StandardCharsets.UTF_8));
                    return "ok";
                default:
                    return "听不懂";
            }
        }
    }

    /** `shell`：只收测试自己的流量。量省不省电时用，不然系统自己的流量会把核心叫醒。 */
    private int vpn(boolean v6, boolean shell) throws Exception {
        if (prepare(this) != null) return -1;
        Builder card = new Builder().setSession("mynthe").setMtu(9000).setBlocking(false)
            .addAddress("10.117.0.1", 30).addDnsServer("10.117.0.2").addRoute("0.0.0.0", 0);
        if (v6) card.addAddress("fdfe:dcba:9876::1", 126).addDnsServer("fdfe:dcba:9876::2").addRoute("::", 0);
        else card.allowFamily(android.system.OsConstants.AF_INET);
        if (shell) card.addAllowedApplication("com.android.shell");
        ParcelFileDescriptor fd = card.establish();
        if (fd == null) return -2;
        up = true;
        return fd.detachFd();
    }

    // ── 核心叫的 ──

    void say(byte[] text) {
        OutputStream out = to;
        if (out == null) return;
        synchronized (out) {
            try {
                out.write(text);
                out.write('\n');
                out.flush();
            } catch (IOException e) {
                to = null;
            }
        }
    }

    int guard(int socket) {
        Integer fixed = answer;
        if (fixed != null) return fixed;
        if (!up) return 1;
        return protect(socket) ? 0 : 2;
    }

    String whose(boolean udp, String from, String to) {
        try {
            int user = getSystemService(ConnectivityManager.class).getConnectionOwnerUid(udp ? 17 : 6, at(from), at(to));
            String[] names = user < 0 ? null : getPackageManager().getPackagesForUid(user);
            return names == null ? null : user + " " + names[0];
        } catch (Exception e) {
            return null;
        }
    }

    private static InetSocketAddress at(String text) throws IOException {
        int colon = text.lastIndexOf(':');
        return new InetSocketAddress(InetAddress.getByName(text.substring(0, colon).replaceAll("[\\[\\]]", "")), Integer.parseInt(text.substring(colon + 1)));
    }
}
