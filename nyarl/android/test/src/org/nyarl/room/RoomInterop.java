package org.nyarl.room;

import android.app.Instrumentation;
import android.os.Bundle;
import java.util.Arrays;
import java.util.concurrent.*;
import org.json.JSONArray;

public final class RoomInterop extends Instrumentation {
    private Bundle params;
    private String room="", heldToken="", failure="";
    private boolean issued, sawText, sawFile, finished, replay, gotProbe;

    @Override public void onCreate(Bundle args){params=args;start();}

    private static byte[] sample(int seed){
        byte[] b=new byte[61337];
        for(int i=0;i<b.length;i++)b[i]=(byte)(i*17+seed);
        return b;
    }
    private static void check(boolean ok,String what){
        if(!ok)throw new IllegalStateException(what);
    }

    private void receive(long id, boolean joining, String raw, byte[] data) throws Exception {
        JSONArray e=new JSONArray(raw);
        switch(e.getString(0)){
            case "ready":
                room=e.getString(3);
                check(e.isNull(2)==joining,"unexpected member directory");
                if(!joining && !issued){issued=true;check(Bridge.send(id,1,"",null),"issue invite");}
                break;
            case "invite":
                Bundle code=new Bundle();code.putString("invite",e.getString(1));sendStatus(1,code);
                break;
            case "message":
                if(e.isNull(1))break;
                if("desktop-check".equals(e.getString(2))) {
                    gotProbe=true;
                    if(replay)sawText=true;
                } else if("checks-complete".equals(e.getString(2)))finished=true;
                break;
            case "display":
                String token=e.getString(1);
                if(!replay){
                    check(gotProbe,"wrong first delivery");
                    heldToken=token;
                    Bridge.close(id); // End the open session without confirming the decrypted content.
                }else{
                    if(!heldToken.isEmpty()){
                        check(gotProbe && sawText && heldToken.equals(token),"unconfirmed message was lost or changed");
                        heldToken="";
                        check(Bridge.send(id,0,"tablet-check",null),"send text");
                        check(Bridge.send(id,2,"tablet-pattern.bin",sample(43)),"send file");
                    }
                    check(Bridge.send(id,4,token,null),"present to test reader");
                    if(finished)check(Bridge.send(id,0,"test-finished",null),"finish reply");
                }
                break;
            case "file":
                if(!e.isNull(1)){check("desktop-pattern.bin".equals(e.getString(2)) && Arrays.equals(data,sample(29)),"desktop file mismatch");sawFile=true;}
                break;
            case "delivered":case "members":case "submitted":
                throw new IllegalStateException("unexpected roster or recipient count");
            case "notice":case "problem":
                if(finished && sawFile && "已提交投递".equals(e.getString(1)))Bridge.close(id);
                break;
        }
    }
    private void session(boolean joining,String mode,String value) {
        long id=Bridge.open();
        check(id!=0,"session did not close");
        ScheduledExecutorService deadline=Executors.newSingleThreadScheduledExecutor();
        deadline.schedule(()->Bridge.close(id),100,TimeUnit.SECONDS);
        try {
            String error=Bridge.run(id,mode,value,params.getString("pin",""),(raw,data)->{
                try{receive(id,joining,raw,data);}catch(Exception ex){failure=ex.toString();Bridge.close(id);}
            });
            check(error!=null && error.isEmpty(),String.valueOf(error));
            check(failure.isEmpty(),failure);
        }finally{deadline.shutdownNow();Bridge.close(id);}
    }
    @Override public void onStart(){
        Bundle report=new Bundle();
        if("yes".equals(params.getString("prepareTestService"))){
            android.content.SharedPreferences prefs=getTargetContext().getSharedPreferences("room-service",0);
            boolean ready=prefs.contains("address") || prefs.edit().putString("address",params.getString("address"))
                .putString("pin",params.getString("pin")).commit();
            report.putString("result",ready?"READY":"FAILED");finish(ready?-1:0,report);return;
        }
        boolean ok=false;
        try{
            RoomStorage.initialize(getTargetContext());
            boolean joining=params.containsKey("invite");
            session(joining, joining?"join":"create", params.getString(joining?"invite":"address"));
            check(!room.isEmpty()&&!heldToken.isEmpty(),"missing first unconfirmed delivery");
            replay=true;gotProbe=false;
            session(joining,"open",room);
            check(sawText&&sawFile&&finished&&heldToken.isEmpty(),"incomplete exchange");
            ok=true;
        }catch(Exception e){failure=e.toString();}
        if(!room.isEmpty())Bridge.forgetLocal(room);
        report.putString("result",ok?"PASS":("FAIL "+failure));
        finish(ok?-1:0,report);
    }
}
