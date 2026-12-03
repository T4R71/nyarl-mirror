package org.nyarl.room;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

/**
 * 房间会话存活期间的前台服务：只做一件事——把本进程留在前台服务优先级上，让 Rust 会话线程
 * 持有的长连接在退到后台后不被系统冻结或回收。界面、会话和状态仍全部在 RoomActivity 里，
 * 通知是这里唯一的用户可见面。
 *
 * <p>类型选 {@code dataSync}：服务期间持续收发消息与文件（含 64 GiB 种子直传），这是网络数据
 * 传输/同步，不是 {@code connectedDevice} 那种与蓝牙/NFC/USB 外设的交互；后者在 Android 14 起
 * 还要求 CHANGE_NETWORK_STATE 一类与本应用无关的权限。代价是 Android 15 起 dataSync 累计时长
 * 有上限，超时由系统回调 {@link #onTimeout}，这里自行收尾。
 */
public final class RoomService extends Service {
    static final String CHANNEL="room-session";
    static final int ID=1;

    /** 进入房间时调用：Android 8 起必须走 startForegroundService，否则后台会被当作普通服务掐掉。 */
    static void start(Context context){
        try{
            context.startForegroundService(new Intent(context,RoomService.class));
        }catch(RuntimeException e){
            // Android 12 起后台不允许启动前台服务；adb 调试通道（DebugBridge）可能在后台建房。
            // 会话照旧跑，只是不再保证后台存活，这比为了通知而崩掉整个进程好。
            Log.w("NyarlService","startForegroundService rejected",e);
        }
    }

    /** 离开房间或退出应用时调用：会话已经关掉，常驻通知没有留下的理由。 */
    static void stop(Context context){
        context.stopService(new Intent(context,RoomService.class));
    }

    @Override public void onCreate(){
        super.onCreate();
        NotificationChannel channel=new NotificationChannel(CHANNEL,"房间连接",NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("保持房间长连接时显示的常驻通知");
        channel.setShowBadge(false);
        getSystemService(NotificationManager.class).createNotificationChannel(channel);
    }

    @Override public int onStartCommand(Intent intent,int flags,int startId){
        // startForegroundService 要求 5 秒内进入前台：这里同步做完，不留窗口。
        Intent open=new Intent(this,RoomActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP|Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent tap=PendingIntent.getActivity(this,0,open,
            PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification notification=new Notification.Builder(this,CHANNEL)
            .setContentTitle("Nyarl 正在保持连接")
            .setContentText("房间消息会在后台继续接收")
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentIntent(tap)
            .setOngoing(true)
            .setShowWhen(false)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build();
        // 三参 startForeground 是 API 29 起才有的；最低支持 28，29 以下只能不带类型。
        if(Build.VERSION.SDK_INT>=29)startForeground(ID,notification,ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        else startForeground(ID,notification);
        // 进程被回收后系统若重拉一个没有会话的服务，只会留下一条假通知；不自启，由下次进入房间重开。
        return START_NOT_STICKY;
    }

    /** Android 15 起 dataSync 前台服务有累计时长上限：系统要求超时后自行停止，否则按崩溃处理。 */
    @Override public void onTimeout(int startId,int fgsType){
        stopSelf(startId);
    }

    @Override public void onDestroy(){
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent){
        return null;
    }
}
