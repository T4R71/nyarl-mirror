package org.nyarl.room;

import android.app.*;
import android.content.*;
import android.database.Cursor;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.*;
import android.provider.OpenableColumns;
import android.text.InputFilter;
import android.util.Log;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.widget.*;
import org.json.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

public final class RoomActivity extends Activity {
    static volatile RoomActivity CURRENT;
    private BroadcastReceiver debugReceiver;
    private static final int INK=0xff172e29, GREEN=0xff155e50, MUTED=0xff526b64, PAPER=0xfff6f8f5, WHITE=0xffffffff, LINE=0xffd9e3dd;
    private static final int FILE_LIMIT=8*1024*1024, OPEN_FILE=10, SAVE_FILE=11, NOTIFY=12;
    private static final long SEED_LIMIT=64L*1024*1024*1024;
    /** 与后端 board::limits::too_big 同一句：数字与理由都要在界面上说清。 */
    private static final String TOO_BIG="单个文件最大 64 GiB：已到中继单次传输与卡片能表达的上限";
    private final ExecutorService files=Executors.newSingleThreadExecutor();
    private final Map<String,String> names=new LinkedHashMap<>();
    private final List<String> members=new ArrayList<>();
    private final Deque<Entry> history=new ArrayDeque<>();
    private final Map<String,Card> cards=new LinkedHashMap<>();
    private final PullState pulls=new PullState();
    private final Set<String> offered=new HashSet<>();
    private final List<String> pendingOffers=new ArrayList<>();
    private LinearLayout root,page,list,controls,cardPanel,cardRows;
    private ScrollView scroll;
    private TextView status,roomTitle;
    private EditText code,draft;
    private long session,fileRequest;
    private String device="",address="",pin="";
    private int nextMember, heldBytes;
    private boolean owner, joined;
    private byte[] saveBytes;
    private Entry lastOwn, lastIncoming;
    private Button participants;
    private String pendingDisplay;
    private boolean resumed, persistent, checkingDisplay;
    private long displayGeneration;
    private static final class Entry {
        LinearLayout row;
        TextView receipt;
        String digest;
        int confirmed,total;
        byte[] data;
    }
    private static final class Card {
        LinearLayout row;
        TextView title,detail,state;
        Button load,drop;
        String cardName="",cid="";
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(null);
        CURRENT=this;
        // 应用目标 SDK 35，清单里的 receiver 收不到隐式广播；界面在时另注册一份，adb 的 -a 广播就能到达。
        debugReceiver=new DebugBridge();
        IntentFilter debugFilter=new IntentFilter("org.nyarl.room.DEBUG");
        if(Build.VERSION.SDK_INT>=33)registerReceiver(debugReceiver,debugFilter,Context.RECEIVER_EXPORTED);
        else registerReceiver(debugReceiver,debugFilter);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(PAPER); getWindow().setNavigationBarColor(PAPER);
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        SharedPreferences settings=getSharedPreferences("room-service",MODE_PRIVATE);
        address=settings.getString("address",""); pin=settings.getString("pin","");
        try { RoomStorage.initialize(this); }
        catch(Exception e){layout();root.addView(text("无法解锁已保存的房间，请检查设备存储后重新打开。",17,INK,false));return;}
        askNotifications();
        home("");
    }
    private int dp(float n){return Math.round(getResources().getDisplayMetrics().density*n);}
    private GradientDrawable shape(int color,int radius,boolean border){
        GradientDrawable d=new GradientDrawable(); d.setColor(color); d.setCornerRadius(dp(radius));
        if(border)d.setStroke(dp(1),LINE); return d;
    }
    private LinearLayout column(){LinearLayout v=new LinearLayout(this); v.setOrientation(LinearLayout.VERTICAL);return v;}
    private TextView text(String value,int size,int color,boolean bold){
        TextView v=new TextView(this);v.setText(value);v.setTextSize(size);v.setTextColor(color);
        if(bold)v.setTypeface(Typeface.DEFAULT,Typeface.BOLD);return v;
    }
    private Button button(String label,boolean primary,View.OnClickListener action){
        Button b=new Button(this);b.setText(label);b.setAllCaps(false);b.setTextSize(15);b.setTextColor(primary?WHITE:GREEN);
        b.setPadding(dp(14),0,dp(14),0);b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(dp(46));
        b.setBackground(shape(primary?GREEN:WHITE,12,!primary));b.setOnClickListener(action);return b;
    }
    private EditText field(String hint,int max){
        EditText e=new EditText(this);e.setSingleLine(true);e.setTextSize(16);e.setTextColor(INK);e.setHintTextColor(MUTED);e.setHint(hint);
        e.setBackground(shape(WHITE,12,true));e.setPadding(dp(14),dp(9),dp(14),dp(9));
        e.setSaveEnabled(false);e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        e.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        e.setFilters(new InputFilter[]{new InputFilter.LengthFilter(max)});return e;
    }
    private void gap(LinearLayout p,int height){p.addView(new View(this),1,dp(height));}
    private void layout(){
        FrameLayout frame=new FrameLayout(this);frame.setBackgroundColor(PAPER);
        root=column();FrameLayout.LayoutParams lp=new FrameLayout.LayoutParams(-1,-1,Gravity.CENTER_HORIZONTAL);
        frame.addView(root,lp);
        frame.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob)->{
            int width=Math.min(dp(790),r-l-frame.getPaddingLeft()-frame.getPaddingRight());
            if(width>0 && root.getParent()==frame && root.getLayoutParams().width!=width){FrameLayout.LayoutParams p=(FrameLayout.LayoutParams)root.getLayoutParams();p.width=width;root.setLayoutParams(p);}
        });
        if(Build.VERSION.SDK_INT>=30){
            getWindow().setDecorFitsSystemWindows(false);
            frame.setOnApplyWindowInsetsListener((v,in)->{
                android.graphics.Insets i=in.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout()|WindowInsets.Type.ime());
                v.setPadding(i.left,i.top,i.right,i.bottom);return in;
            });
        }
        root.setPadding(dp(18),dp(14),dp(18),dp(12));frame.setSaveEnabled(false);
        root.setFocusableInTouchMode(true);setContentView(frame);
    }
    private void home(String notice){
        layout();
        ScrollView form=new ScrollView(this);form.setFillViewport(true);root.addView(form,-1,-1);
        page=column();page.setGravity(Gravity.CENTER_VERTICAL);page.setPadding(dp(6),dp(12),dp(6),dp(18));form.addView(page);
        page.addView(text("群聊",35,INK,true));gap(page,28);page.addView(text("加入房间",21,INK,true));gap(page,10);
        code=field("粘贴朋友发来的邀请码",1030);page.addView(code,-1,dp(52));gap(page,12);
        page.addView(button("加入房间",true,v->{String s=code.getText().toString().trim();if(s.isEmpty()){hint("请粘贴完整的邀请码");return;}code.setText("");start("join",s,"");}),-1,dp(48));
        gap(page,12);page.addView(button("创建房间",false,v->createDialog()),-1,dp(48));gap(page,16);
        try {
            JSONArray rooms = new JSONArray(Bridge.rooms());
            for (int i=0;i<rooms.length();i++) {
                String id=rooms.getString(i);
                Button open=button("打开房间 · "+id.substring(0,8),false,v->start("open",id,""));
                open.setOnLongClickListener(v->{
                    new AlertDialog.Builder(this).setTitle("忘记这个房间？")
                        .setMessage("删除本机入群凭据后，需要新邀请才能重新加入。群主同时会失去管理权限。")
                        .setNegativeButton("取消",null).setPositiveButton("忘记",(d,w)->home(Bridge.forgetLocal(id)?"已忘记房间":"无法删除房间")).show();
                    return true;
                });
                page.addView(open,-1,dp(48)); gap(page,8);
            }
        } catch(JSONException e){notice="无法读取房间";}
        status=text(notice,14,MUTED,false);page.addView(status);
    }
    private void createDialog(){
        LinearLayout form=column();form.setPadding(dp(22),dp(12),dp(22),0);
        form.addView(text("服务地址",14,MUTED,true));gap(form,5);
        EditText host=field("例如 192.168.1.10:9000",255);host.setText(address);form.addView(host);
        gap(form,14);form.addView(text("服务校验码",14,MUTED,true));gap(form,5);
        EditText key=field("粘贴管理员给的校验码",129);key.setText(pin);form.addView(key);
        new AlertDialog.Builder(this).setTitle("创建房间").setView(form).setNegativeButton("取消",null)
            .setPositiveButton("创建",(d,w)->{address=host.getText().toString().trim();pin=key.getText().toString().trim();start("create",address,pin);}).show();
    }
    private boolean start(String mode,String value,String key){
        long id=Bridge.open();if(id==0){hint("上一次连接正在结束，请稍后再试");return false;}
        session=id;owner=mode.equals("create");joined=false;chat();
        // 从这一刻起会话是活的：退到后台靠前台服务保命，离开或退出时在 reset() 里停掉。
        RoomService.start(this);
        new Thread(()->{
            String failure=Bridge.run(id,mode,value,key,(json,bytes)->{
                Log.i("NyarlEvent","EV "+json);
                runOnUiThread(()->{
                    if(session!=id)return;
                    try {apply(new JSONArray(json),bytes);} catch(JSONException e){leave("收到的房间信息无效");}
                });
            });
            runOnUiThread(()->{if(session==id)leave(failure==null||failure.isEmpty()?"会话已结束":failure);});
        },"room-connection").start();
        return true;
    }
    private void chat(){
        layout();LinearLayout bar=new LinearLayout(this);bar.setGravity(Gravity.CENTER_VERTICAL);root.addView(bar);
        roomTitle=text("房间",24,INK,true);bar.addView(roomTitle,new LinearLayout.LayoutParams(0,-2,1));
        participants=button("成员",false,v->roster());participants.setVisibility(View.GONE);bar.addView(participants);bar.addView(button("关闭",false,v->confirmLeave()));
        gap(root,7);status=text("正在连接…",14,MUTED,false);root.addView(status);gap(root,8);
        cardPanel=column();cardPanel.setVisibility(View.GONE);root.addView(cardPanel);
        cardPanel.addView(text("可下载文件",13,MUTED,true));
        ScrollView shelf=new ScrollView(this);shelf.setVerticalScrollBarEnabled(false);cardRows=column();shelf.addView(cardRows);
        cardPanel.addView(shelf,-1,dp(132));gap(root,10);
        scroll=new ScrollView(this);scroll.setVerticalScrollBarEnabled(false);scroll.setOnScrollChangeListener((v,x,y,ox,oy)->checkDisplay());list=column();scroll.addView(list);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));gap(root,8);
        controls=new LinearLayout(this);controls.setGravity(Gravity.CENTER_VERTICAL);root.addView(controls);
        controls.addView(button("文件",false,v->pickFile()));draft=field("发消息",4096);
        LinearLayout.LayoutParams edit=new LinearLayout.LayoutParams(0,dp(46),1);edit.setMargins(dp(7),0,dp(7),0);controls.addView(draft,edit);
        draft.setImeOptions(EditorInfo.IME_ACTION_SEND|EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        draft.setOnEditorActionListener((v,a,e)->{if(a==EditorInfo.IME_ACTION_SEND){sendText();return true;}return false;});
        controls.addView(button("发送",true,v->sendText()));controls.setVisibility(View.GONE);
    }
    private void hint(String s){if(status!=null)status.setText(s);}
    private boolean send(int kind,String text,byte[] data){
        if(!joined || session==0 || !Bridge.send(session,kind,text,data)){hint("暂时无法发送，请检查内容或稍后再试");return false;}return true;
    }
    private void sendText(){String s=draft.getText().toString();if(!s.trim().isEmpty() && send(0,s,null))draft.setText("");}
    private void roster(){
        if(!joined)return;
        String[] rows=new String[members.size()];
        for(int i=0;i<rows.length;i++){String id=members.get(i);rows[i]=names.get(id)+(id.equals(device)?"（我）":"");}
        ArrayList<String> ids=new ArrayList<>(members);
        AlertDialog.Builder b=new AlertDialog.Builder(this).setTitle("房间成员").setItems(rows,(d,i)->{
            String id=ids.get(i);if(owner&&!id.equals(device))new AlertDialog.Builder(this).setMessage("移出"+names.get(id)+"？")
                .setNegativeButton("取消",null).setPositiveButton("移出",(x,w)->send(3,id,null)).show();
        }).setNegativeButton("关闭",null);
        if(owner)b.setPositiveButton("复制邀请码",(d,w)->send(1,"",null));b.show();
    }
    private void roster(JSONArray ids) throws JSONException {
        members.clear();
        for(int i=0;i<ids.length();i++){String id=ids.getString(i);members.add(id);
            if(!names.containsKey(id))names.put(id,i==0?"群主":"成员 "+(++nextMember));}
        joined=members.contains(device);controls.setVisibility(joined?View.VISIBLE:View.GONE);
        roomTitle.setText(joined?"房间 · "+members.size()+" 人":"加入房间");
        hint(joined?(owner && members.size()==1?"在「成员」里复制邀请码，邀请朋友加入":"已加入房间"):"正在等待群主确认…");
    }
    private void apply(JSONArray e,byte[] bytes) throws JSONException {
        switch(e.getString(0)){
            case "ready":
                persistent=true; device=e.getString(1); owner=!e.isNull(2); joined=true;
                participants.setVisibility(owner?View.VISIBLE:View.GONE);
                if(owner){
                    roster(e.getJSONArray(2));
                    if(!address.isEmpty()&&!pin.isEmpty())getSharedPreferences("room-service",MODE_PRIVATE).edit().putString("address",address).putString("pin",pin).apply();
                } else {controls.setVisibility(View.VISIBLE);roomTitle.setText("房间");hint("已打开房间");}
                break;
            case "display":pendingDisplay=e.getString(1);if(lastIncoming!=null)lastIncoming.row.post(this::checkDisplay);break;
            case "connected":
                participants.setVisibility(View.VISIBLE);
                device=e.getString(1);roster(e.getJSONArray(2));
                if(owner)getSharedPreferences("room-service",MODE_PRIVATE).edit().putString("address",address).putString("pin",pin).apply();break;
            case "members":roster(e.getJSONArray(1));break;
            case "sync":if(joined && members.size()>1){int count=e.getJSONArray(1).length();hint(count==0?"已连接":count+" 位成员近期未确认，仍可发送");}break;
            case "invite":
                ClipData clip=ClipData.newPlainText("房间邀请",e.getString(1));
                PersistableBundle extras=new PersistableBundle();extras.putBoolean("android.content.extra.IS_SENSITIVE",true);clip.getDescription().setExtras(extras);
                ((ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(clip);hint("邀请码已复制，可发给一位朋友");break;
            case "message":bubble(e.isNull(1)?null:e.getString(1),e.getString(2),null,null);break;
            case "file":bubble(e.isNull(1)?null:e.getString(1),e.getString(2)+" · "+e.getInt(3)+" 字节",e.getString(2),bytes);break;
            case "submitted":if(lastOwn!=null){lastOwn.digest=e.getString(1);lastOwn.total=e.getInt(2);lastOwn.receipt.setText("已发出");}break;
            case "delivered":
                JSONArray hashes=e.getJSONArray(2);for(int i=0;i<hashes.length();i++){String hash=hashes.getString(i);for(Entry m:history)if(hash.equals(m.digest)){m.confirmed++;m.receipt.setText(m.confirmed+"/"+m.total+" 人确认接收");break;}}break;
            case "card":card(e.optString(1,""),e.optLong(2),e.optString(3,""),e.optInt(4));break;
            case "pull":progress(e.optString(1,""),e.optLong(2),e.optLong(3));break;
            case "pulldone":pulled(e.optString(1,""),e.optString(2,""));break;
            case "pullfail":failed(e.optString(1,""),e.optString(2,""),e.optString(3,""));break;
            // 后端拒绝/失败：/pull 被当场拒绝只来一条 problem，卡片必须复位成可重试。
            case "problem":rejected(e.optString(1,""));break;
            case "notice":hint(e.getString(1));break;
            case "removed":leave("你已被移出房间");break;
        }
    }
    private void bubble(String author,String body,String name,byte[] data){
        Entry m=new Entry();boolean mine=author==null; m.data=data;
        m.row=column();m.row.setGravity(mine?Gravity.END:Gravity.START);m.row.setPadding(0,dp(4),0,dp(6));list.addView(m.row);
        m.row.addView(text(mine?"我":names.getOrDefault(author,"成员 "+(mine?"":author.substring(0,8))),12,MUTED,true));
        TextView message=text(body,16,mine?WHITE:INK,false);message.setTextIsSelectable(true);
        message.setMaxWidth(dp(540));message.setBackground(shape(mine?GREEN:WHITE,14,!mine));message.setPadding(dp(14),dp(10),dp(14),dp(10));
        m.row.addView(message,-2,-2);
        if(data!=null){heldBytes+=data.length;m.row.addView(button("另存为…",false,v->chooseSave(name,m.data)));}
        m.receipt=text("",11,MUTED,false);if(mine){m.row.addView(m.receipt);lastOwn=m;}
        if(!mine){
            lastIncoming=m;
            m.row.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob)->checkDisplay());
        }
        history.addLast(m);
        while(history.size()>150 || heldBytes>2*FILE_LIMIT){
            Entry old=history.removeFirst();if(old.data!=null){heldBytes-=old.data.length;old.data=null;}list.removeView(old.row);
        }
        ScrollView viewport=scroll; viewport.post(()->viewport.fullScroll(View.FOCUS_DOWN));
    }
    private Card newCard(String cid){
        Card c=new Card();c.cid=cid;
        c.row=column();c.row.setPadding(0,dp(2),0,dp(3));
        LinearLayout head=new LinearLayout(this);head.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout meta=column();
        c.title=text("",13,INK,true);c.title.setSingleLine(true);c.title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        c.detail=text("",12,MUTED,false);c.detail.setSingleLine(true);c.detail.setEllipsize(android.text.TextUtils.TruncateAt.END);
        meta.addView(c.title,-1,-2);meta.addView(c.detail,-1,-2);
        head.addView(meta,new LinearLayout.LayoutParams(0,-2,1));
        c.drop=button("撤销",false,v->drop(c));c.drop.setMinHeight(dp(38));c.drop.setVisibility(View.GONE);head.addView(c.drop);
        c.load=button("下载",true,v->pull(c));c.load.setMinHeight(dp(38));head.addView(c.load);
        c.state=text("",12,MUTED,false);c.state.setSingleLine(true);c.state.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        c.state.setVisibility(View.GONE);c.state.setTextIsSelectable(true);
        c.row.addView(head);c.row.addView(c.state);
        return c;
    }
    private void card(String name,long size,String cid,int seeds){
        if(cardRows==null||cid.isEmpty())return;
        Card c=cards.get(cid);
        if(c==null){c=newCard(cid);cards.put(cid,c);cardRows.addView(c.row);}
        c.cardName=name;c.title.setText(tail(name));c.detail.setText(human(size)+" · "+seeds+" 个种子");
        if(!offered.contains(cid)&&pendingOffers.remove(name+(char)0+size)){offered.add(cid);c.drop.setVisibility(View.VISIBLE);}
        cardPanel.setVisibility(View.VISIBLE);
    }
    private void pull(Card c){
        if(!send(7,c.cid,null))return;
        if(!pulls.request(c.cid))return;
        loading(c,"已请求，等待对方接受");
    }
    private void drop(Card c){
        if(!send(8,c.cid,null))return;
        pulls.finish(c.cid);
        offered.remove(c.cid);cards.remove(c.cid);cardRows.removeView(c.row);
        if(cards.isEmpty())cardPanel.setVisibility(View.GONE);
    }
    /** 还在等的那张同名卡：进度只认它，免得把「给别人做种」的进度画到下载卡上。 */
    private Card pending(String name){
        if(name.isEmpty())return null;
        for(Card c:cards.values())if(pulls.isPending(c.cid)&&name.equals(c.cardName))return c;
        return null;
    }
    /** 结果事件只带文件名：先认还在等的那张，没有再退到任意同名卡（落盘的一定是下载）。 */
    private Card source(String name){
        Card c=pending(name);
        if(c!=null)return c;
        if(name.isEmpty())return null;
        for(Card c2:cards.values())if(name.equals(c2.cardName))return c2;
        return null;
    }
    private Card target(String cid){return cid==null?null:cards.get(cid);}
    private void loading(Card c,String line){
        c.load.setEnabled(false);c.load.setText("下载中…");
        c.state.setVisibility(View.VISIBLE);c.state.setText(line);
    }
    /** 回到可重试：按钮复原，卡片留下这次的结果。 */
    private void rearm(Card c,String line){
        pulls.finish(c.cid);
        c.load.setEnabled(true);c.load.setText("下载");
        c.state.setVisibility(View.VISIBLE);c.state.setText(line);
    }
    private void progress(String name,long done,long total){
        Card c=pending(name);if(c==null)return;
        pulls.accepted(c.cid);
        loading(c,"已拉取 "+human(done)+"/"+human(total));
    }
    private void pulled(String name,String path){
        Card c=source(name);
        if(c==null){hint("已下载："+path);return;}
        rearm(c,"已下载："+path);
    }
    /**
     * 传输失败带 cid 与方向：只复位事件里那张卡片，同一时刻在拉的另一张照旧。
     * 上传方向（自己分享的文件做种失败）的 cid 是分享者自己那张卡：它不在拉取队列里，
     * 也没有「下载」可点，所以只把原因写在卡上，不碰拉取队列、不承诺可重试。
     */
    private void failed(String cid,String direction,String reason){
        String line=PullState.failureText(direction,reason);
        if(PullState.upload(direction)){
            Card mine=target(cid);
            if(mine==null){hint(line);return;}
            mine.state.setVisibility(View.VISIBLE);mine.state.setText(line);
            return;
        }
        pulls.failed(cid);
        Card c=target(cid);
        if(c==null){hint(line);return;}
        rearm(c,line);
    }
    /** /pull 被后端当场拒绝：只来一条 Problem，不带卡片，归给最早一单还在等接受的卡。 */
    private void rejected(String reason){
        Card c=target(pulls.reject());
        if(c==null){hint(reason);return;}
        rearm(c,"失败："+reason+"，可重试");
    }
    private static String tail(String name){return name.length()<=26?name:"…"+name.substring(name.length()-26);}
    private static String human(long size){
        double kib=1024.,mib=kib*kib,gib=mib*kib;
        if(size<1024)return size+" 字节";
        if(size<mib)return String.format(Locale.US,"%.1f KiB",size/kib);
        if(size<gib)return String.format(Locale.US,"%.1f MiB",size/mib);
        return String.format(Locale.US,"%.1f GiB",size/gib);
    }
    private static String safeName(String name){
        StringBuilder b=new StringBuilder();
        for(int i=0;i<name.length();i++){char ch=name.charAt(i);b.append(ch<32||ch==127||ch==':'||ch=='/'||ch=='\\'?'_':ch);}
        String s=b.toString().trim();
        while(s.endsWith(".")||s.endsWith(" "))s=s.substring(0,s.length()-1);
        if(s.isEmpty())s="文件";
        if(s.length()>60)s="…"+s.substring(s.length()-60);
        return s.replace("..","__");
    }
    private void offer(long id,Uri uri,String name,long size){
        if(size>SEED_LIMIT){runOnUiThread(()->{if(session==id)hint(TOO_BIG);});return;}
        final File temp=new File(getCacheDir(),"offer-"+System.currentTimeMillis()+"-"+safeName(name));
        long copied=0;
        try(InputStream in=getContentResolver().openInputStream(uri)){
            if(in==null)throw new IOException();
            try(OutputStream out=new FileOutputStream(temp)){
                byte[] block=new byte[1024*1024];int n;
                while((n=in.read(block))!=-1){if(copied+n>SEED_LIMIT)throw new IOException(TOO_BIG);out.write(block,0,n);copied+=n;}
            }
        }catch(Exception ex){
            temp.delete();
            final String why=TOO_BIG.equals(ex.getMessage())?TOO_BIG:"复制文件失败，没法作为种子提供";
            runOnUiThread(()->{if(session==id)hint(why);});
            return;
        }
        final long total=copied;
        runOnUiThread(()->{
            if(session!=id)return;
            if(!send(6,temp.getAbsolutePath(),null)){temp.delete();return;}
            pendingOffers.add(temp.getName()+(char)0+total);
            hint("已作为种子提供："+name);
        });
    }
    private void pickFile(){
        fileRequest=session;
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        startActivityForResult(i,OPEN_FILE);
    }
    private void chooseSave(String name,byte[] data){
        if(data==null)return;saveBytes=data;fileRequest=session;
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE,name),SAVE_FILE);
    }
    @Override protected void onActivityResult(int req,int result,Intent intent){
        super.onActivityResult(req,result,intent);
        long id=fileRequest;byte[] chosen=saveBytes;saveBytes=null;
        if(id==0||id!=session||result!=RESULT_OK||intent==null||intent.getData()==null)return;
        Uri uri=intent.getData();
        if(!"content".equals(uri.getScheme())){hint("请选择系统文件选择器中的文件");return;}
        files.execute(()->{
            try {
                if(req==SAVE_FILE && chosen!=null){try(OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out==null)throw new IOException();out.write(chosen);}
                    runOnUiThread(()->{if(session==id)hint("文件已保存");});
                }else if(req==OPEN_FILE){
                    String name="文件";long size=-1;
                    try(Cursor c=getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE},null,null,null)){
                        if(c!=null&&c.moveToFirst()){if(!c.isNull(0))name=c.getString(0);if(!c.isNull(1))size=c.getLong(1);}}
                    final String picked=name;final long pickedSize=size;
                    if(pickedSize<0){runOnUiThread(()->{if(session==id)hint("读不到文件大小，请换一个文件");});return;}
                    if(pickedSize>FILE_LIMIT){offer(id,uri,picked,pickedSize);return;}
                    byte[] data;try(InputStream in=getContentResolver().openInputStream(uri);ByteArrayOutputStream out=new ByteArrayOutputStream()){
                        if(in==null)throw new IOException();byte[] block=new byte[32768];int n;
                        while((n=in.read(block))!=-1){if(out.size()+n>FILE_LIMIT)throw new IOException("单个文件最多 8 MiB");out.write(block,0,n);}data=out.toByteArray();}
                    runOnUiThread(()->{if(session==id)send(2,picked,data);});
                }
            }catch(Exception ex){runOnUiThread(()->{if(session==id)hint("单个文件最多 8 MiB".equals(ex.getMessage())?ex.getMessage():"文件读写失败");});}
        });
    }
    private boolean visible(Entry entry) {
        return resumed && hasWindowFocus() && entry!=null && entry.row.isShown()
                && entry.row.getGlobalVisibleRect(new android.graphics.Rect());
    }
    private void checkDisplay() {
        if(checkingDisplay || pendingDisplay==null || !visible(lastIncoming))return;
        final long id=session, generation=displayGeneration;
        final Entry entry=lastIncoming;
        final String token=pendingDisplay;
        checkingDisplay=true;
        entry.row.postOnAnimation(()->entry.row.postOnAnimation(()->{
            if(generation!=displayGeneration)return;
            checkingDisplay=false;
            if(id==session && token.equals(pendingDisplay) && visible(entry)){
                if(Bridge.send(id,4,token,null))pendingDisplay=null;
                else entry.row.postDelayed(this::checkDisplay,100);
            }
        }));
    }
    @Override public void onWindowFocusChanged(boolean focus){super.onWindowFocusChanged(focus);if(focus)checkDisplay();else {displayGeneration++;checkingDisplay=false;}}
    @Override protected void onResume(){super.onResume();CURRENT=this;resumed=true;checkDisplay();}
    @Override protected void onPause(){resumed=false;displayGeneration++;checkingDisplay=false;super.onPause();}
    private void confirmLeave(){
        AlertDialog.Builder b=new AlertDialog.Builder(this).setTitle("关闭聊天？")
            .setMessage(persistent?"本次聊天会清空，下次可以从首页打开房间。":"本次聊天会清空。")
            .setNegativeButton("取消",null).setPositiveButton("关闭聊天",(d,w)->leave("聊天已关闭"));
        if(persistent)b.setNeutralButton("退出群组",(d,w)->new AlertDialog.Builder(this).setTitle("确定退出群组？")
            .setMessage(owner?"退出后会失去这个房间的管理权限。":"再次加入需要新的邀请。")
            .setNegativeButton("取消",null).setPositiveButton("退出",(x,z)->send(5,"",null)).show());
        b.show();
    }
    private void reset(){
        long id=session;session=0;if(id!=0)Bridge.close(id);
        RoomService.stop(this);
        displayGeneration++;checkingDisplay=false;persistent=false;pendingDisplay=null;lastIncoming=null;participants=null;
        history.clear();members.clear();names.clear();lastOwn=null;saveBytes=null;fileRequest=0;
        heldBytes=0;nextMember=0;device="";joined=false;offered.clear();pendingOffers.clear();cards.clear();pulls.clear();
        if(list!=null)list.removeAllViews();list=null;draft=null;controls=null;scroll=null;roomTitle=null;cardPanel=null;cardRows=null;
    }
    private void leave(String why){reset();home(why);}
    @Override public void onBackPressed(){if(session!=0)confirmLeave();else super.onBackPressed();}
    /** Android 13 起常驻通知要 POST_NOTIFICATIONS；拒绝只影响通知可见性，前台服务照常运行。 */
    private void askNotifications(){
        if(Build.VERSION.SDK_INT<33||checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                ==android.content.pm.PackageManager.PERMISSION_GRANTED)return;
        requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},NOTIFY);
    }
    @Override protected void onSaveInstanceState(Bundle b){/* Session and drafts live in memory only. */}
    // adb 调试入口：DebugBridge 调用，发布包里不可达。
    boolean debugCreate(String host,String key){address=host;pin=key;return start("create",address,pin);}
    boolean debugJoin(String invite){return start("join",invite,"");}
    boolean debugSend(int kind,String text){return send(kind,text,null);}
    void debugQuit(){leave("聊天已关闭");}
    @Override protected void onDestroy(){if(CURRENT==this)CURRENT=null;if(debugReceiver!=null)unregisterReceiver(debugReceiver);reset();files.shutdownNow();super.onDestroy();}
}
