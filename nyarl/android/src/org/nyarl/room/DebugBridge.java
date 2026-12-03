package org.nyarl.room;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.util.Base64;
import android.util.Log;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.File;

/**
 * adb 驱动的调试通道，只在 debuggable 构建里响应；显式组件广播最可靠：
 * adb shell am broadcast -n org.nyarl.room/.DebugBridge --es cmd64 (echo -n '{"op":"say","text":"hi"}' | base64 -w0)
 * cmd 收原始 JSON，cmd64 收其 base64（避免 adb shell 的引号被逐层吃掉）。
 * 每个 Bridge 事件与命令结果都以 "EV {json}" 一行打到 logcat 的 NyarlEvent。
 */
public final class DebugBridge extends BroadcastReceiver {
    private static final String EVENT="NyarlEvent", DEBUG="NyarlDebug";

    @Override public void onReceive(Context context,Intent intent){
        // 发布包没有 FLAG_DEBUGGABLE：直接返回，调试通道在发布包里没有可达路径。
        if((context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE)==0)return;
        String raw=intent.getStringExtra("cmd"),b64=intent.getStringExtra("cmd64");
        // cmd64 让长 JSON 免于 adb shell 的多层引号；解不出就报错，不猜内容。
        if(b64!=null){
            try { raw=new String(Base64.decode(b64.trim(),Base64.NO_WRAP),java.nio.charset.StandardCharsets.UTF_8); }
            catch(Exception e){ fail("cmd64 解码失败"); return; }
        }
        if(raw==null){fail("缺少 cmd");return;}
        JSONObject cmd;
        try { cmd=new JSONObject(raw); } catch(JSONException e){ fail("cmd 不是 JSON"); return; }
        String op=cmd.optString("op","");
        RoomActivity room=RoomActivity.CURRENT;
        if(room==null){fail("界面未运行");return;}
        switch(op){
            case "create":{
                String address=cmd.optString("address","").trim(),pin=cmd.optString("pin","").trim();
                if(address.isEmpty()||pin.isEmpty()){fail("create 需要 address 与 pin");return;}
                if(!room.debugCreate(address,pin)){fail("上一次连接正在结束");return;}
                break;
            }
            case "join":{
                String code=cmd.optString("code","").trim();
                if(code.isEmpty()){fail("join 需要 code");return;}
                if(!room.debugJoin(code)){fail("上一次连接正在结束");return;}
                break;
            }
            case "invite":
                if(!room.debugSend(1,"")){fail("未加入房间");return;}
                break;
            case "say":{
                String text=cmd.optString("text","");
                if(text.trim().isEmpty()){fail("say 需要 text");return;}
                if(!room.debugSend(0,text)){fail("未加入房间或内容不被接受");return;}
                break;
            }
            case "offer":{
                String path=cmd.optString("path","");
                if(path.isEmpty()||!new File(path).isFile()){fail("路径不存在或不是普通文件");return;}
                if(!room.debugSend(6,path)){fail("未加入房间或路径不被接受");return;}
                break;
            }
            case "pull":case "drop":{
                String cid=cmd.optString("cid","");
                if(cid.isEmpty()){fail(op+" 需要 cid");return;}
                if(!room.debugSend(op.equals("pull")?7:8,cid)){fail("未加入房间或 cid 不被接受");return;}
                break;
            }
            case "leave":
                if(!room.debugSend(5,"")){fail("未加入房间");return;}
                break;
            case "quit":
                room.debugQuit();
                break;
            case "rooms":{
                String rooms=Bridge.rooms();
                try {
                    log(new JSONObject().put("op","ok").put("cmd","rooms")
                        .put("rooms",rooms==null?new JSONArray():new JSONArray(rooms)).toString());
                } catch(JSONException e){ fail("房间列表读不出"); }
                return;
            }
            default:
                fail("未知命令");
                return;
        }
        done(op);
    }
    private static void done(String op){
        try { log(new JSONObject().put("op","ok").put("cmd",op).toString()); }
        catch(JSONException e){ log("{\"op\":\"ok\"}"); }
    }
    private static void fail(String reason){
        Log.w(DEBUG,reason);
        try { log(new JSONObject().put("op","error").put("reason",reason).toString()); }
        catch(JSONException e){ log("{\"op\":\"error\"}"); }
    }
    private static void log(String json){ Log.i(EVENT,"EV "+json); }
}
