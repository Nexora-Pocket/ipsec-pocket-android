/*
 * Copyright (C) 2026 Nexora Pocket
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

package org.strongswan.android.ui;

import android.app.*;
import android.content.*;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.*;
import android.security.KeyChain;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.text.InputType;
import android.util.Patterns;
import android.view.*;
import android.widget.*;
import org.json.*;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.*;
import java.security.KeyStore;
import java.util.*;
import java.util.regex.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import android.util.Base64;
import org.strongswan.android.BuildConfig;
import org.strongswan.android.R;
import org.strongswan.android.logic.PocketSession;
import org.strongswan.android.logic.CharonVpnService;

/** Main screen. Home, Profiles, Tools and Settings as in v0.8.2, recovered from that build. */
public class PocketVpnActivity extends Activity {
    private static final int NAVY=0xff102b3c, TEAL=0xff087f75, MUTED=0xff526471, WHITE=Color.WHITE;
    private static final String PREF="pocket_profiles", KEY="pocket_credentials_v1", NO_SAMPLES="No samples yet";
    static final String SOURCE="https://github.com/Nexora-Pocket/ipsec-pocket-android";
    static final String[] TABS={"Home","Profiles","Tools","Settings"};
    int BG,CARD,INK,SUB,MINT,BLUE,AMBER,LINE,TINT; boolean dark;
    SharedPreferences prefs; JSONObject chosen; private JSONObject queued; int tab;
    LinearLayout page,bar; ScrollView scroll;
    TextView stateText,elapsed,action,connection,caption,rateD,rateU,volume,capText,pingInfo; View power; Plot plot; Button rec,saveCap,wipe,run; EditText target;
    final float[] down=new float[60],up=new float[60]; long[] last; long time;
    String address="",result=NO_SAMPLES; java.lang.Process pingProc; boolean testing; int token;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private final Runnable tick=this::update;

    private int dp(int n){return (int)(n*getResources().getDisplayMetrics().density+.5f);}
    private GradientDrawable bg(int color,int radius){GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;}
    private LinearLayout column(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
    private TextView label(String s,int size,int color,boolean bold){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);if(bold)t.setTypeface(null,Typeface.BOLD);return t;}
    private void pad(View v,int n){v.setPadding(dp(n),dp(n),dp(n),dp(n));}
    private Button button(String text,Runnable f){Button b=new Button(this);b.setAllCaps(false);b.setText(text);b.setTextSize(15);b.setTextColor(WHITE);b.setBackgroundTintList(ColorStateList.valueOf(TEAL));b.setOnClickListener(v->f.run());return b;}
    private void space(LinearLayout l,int n){l.addView(new View(this),new LinearLayout.LayoutParams(1,dp(n)));}
    private void toast(String t){Toast.makeText(this,t,Toast.LENGTH_LONG).show();}
    private JSONArray list(){try{return new JSONArray(getSharedPreferences(PREF,0).getString("profiles","[]"));}catch(Exception e){return new JSONArray();}}
    private void store(JSONArray a){getSharedPreferences(PREF,0).edit().putString("profiles",a.toString()).apply();}
    private javax.crypto.SecretKey key()throws Exception{if(android.os.Build.VERSION.SDK_INT<23)throw new IllegalStateException("Saved secrets require Android 6 or later.");KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);if(!ks.containsAlias(KEY)){KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");g.init(new KeyGenParameterSpec.Builder(KEY,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());g.generateKey();}return (javax.crypto.SecretKey)ks.getKey(KEY,null);}
    private String encrypt(JSONObject j,String id)throws Exception{Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key());c.updateAAD(id.getBytes(java.nio.charset.StandardCharsets.UTF_8));return Base64.encodeToString(c.getIV(),Base64.NO_WRAP)+"."+Base64.encodeToString(c.doFinal(j.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)),Base64.NO_WRAP);}
    private JSONObject decrypt(JSONObject j)throws Exception{String s=j.optString("secret");if(s.isEmpty())return new JSONObject();String[] a=s.split("\\.");Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Base64.decode(a[0],Base64.NO_WRAP)));c.updateAAD(j.optString("id").getBytes(java.nio.charset.StandardCharsets.UTF_8));return new JSONObject(new String(c.doFinal(Base64.decode(a[1],Base64.NO_WRAP)),java.nio.charset.StandardCharsets.UTF_8));}
    private void remove(JSONObject j){JSONArray a=list(),b=new JSONArray();for(int i=0;i<a.length();i++){JSONObject p=a.optJSONObject(i);if(p!=null&&!p.optString("id").equals(j.optString("id")))b.put(p);}store(b);refresh();}
    private void save(JSONObject j){JSONArray a=list(),b=new JSONArray();for(int i=0;i<a.length();i++){JSONObject p=a.optJSONObject(i);if(p!=null&&!p.optString("id").equals(j.optString("id")))b.put(p);}b.put(j);store(b);prefs.edit().putString("chosen",j.optString("id")).apply();refresh();}

    /** Dark mode is the default, as before. */
    void scheme(){
        dark=prefs.getBoolean("night",true);
        BG=dark?0xff08131f:0xfff2f7fa;CARD=dark?0xff112333:WHITE;INK=dark?0xfff0f8ff:0xff10263b;SUB=dark?0xffa2b7ca:0xff4c657a;
        MINT=dark?0xff52e2c4:0xff006e60;BLUE=dark?0xff89b9ff:0xff215fae;AMBER=dark?0xffffc56e:0xffa04f00;LINE=dark?0xff22394a:0xffd4e3ee;TINT=dark?0xff133c40:0xffd5f5ef;
        getWindow().getDecorView().setSystemUiVisibility(dark||Build.VERSION.SDK_INT<26?0:View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(CARD);
    }
    @Override public void onCreate(Bundle b){
        super.onCreate(b);prefs=getSharedPreferences(PREF,0);scheme();
        // Screenshots are allowed except while a secret is revealed, see ProfileExport.maskInput().
        ProfileExport.allowScreen(getWindow(),WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout frame=column();frame.setFitsSystemWindows(true);frame.setBackgroundColor(BG);
        if(Build.VERSION.SDK_INT>=30)frame.setOnApplyWindowInsetsListener((v,insets)->{android.graphics.Insets i=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout()|WindowInsets.Type.ime());v.setPadding(i.left,i.top,i.right,i.bottom);return insets;});
        scroll=new ScrollView(this);page=column();pad(page,18);scroll.addView(page);frame.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        bar=new LinearLayout(this);bar.setBackgroundColor(CARD);frame.addView(bar,new LinearLayout.LayoutParams(-1,-2));
        setContentView(frame);show(b==null?0:b.getInt("tab"));
    }
    @Override protected void onSaveInstanceState(Bundle b){super.onSaveInstanceState(b);b.putInt("tab",tab);}
    @Override protected void onStart(){super.onStart();handler.removeCallbacks(tick);update();}
    @Override protected void onStop(){handler.removeCallbacks(tick);CaptureSession.sample(Diagnostics.READ);cancelTest();super.onStop();}
    // A finished screen ends the capture but keeps what was recorded.
    @Override protected void onDestroy(){handler.removeCallbacks(tick);if(isFinishing()&&CaptureSession.until!=0)CaptureSession.sample(Diagnostics.STOP);super.onDestroy();}

    private LinearLayout row(LinearLayout l){LinearLayout r=new LinearLayout(this);r.setGravity(Gravity.CENTER_VERTICAL);l.addView(r,new LinearLayout.LayoutParams(-1,-2));return r;}
    private void flex(LinearLayout l,View v){l.addView(v,new LinearLayout.LayoutParams(0,-2,1));}
    private void gap(LinearLayout l,int n){l.addView(new View(this),new LinearLayout.LayoutParams(dp(n),1));}
    private LinearLayout panel(){space(page,12);LinearLayout c=column();GradientDrawable g=bg(CARD,22);g.setStroke(dp(1),LINE);c.setBackground(g);pad(c,17);page.addView(c,new LinearLayout.LayoutParams(-1,-2));return c;}
    private TextView txt(LinearLayout l,String s,int size,int color,boolean bold){TextView t=label(s,size,color,bold);l.addView(t);return t;}
    private TextView eyebrow(LinearLayout l,String s){TextView t=txt(l,s,11,SUB,true);t.setLetterSpacing(.12f);return t;}
    private void header(String title,String text){space(page,6);txt(page,title,28,INK,true);space(page,5);txt(page,text,14,SUB,false);space(page,6);}
    private Button btn(String s,Runnable f,boolean primary){Button b=button(s,f);b.setBackgroundTintList(null);b.setMinWidth(0);b.setMinimumWidth(0);b.setTextColor(primary?0xff04271f:MINT);b.setMinHeight(dp(48));pad(b,8);b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33000000),bg(primary?0xff55e6c5:TINT,14),null));return b;}
    private void link(LinearLayout l,String title,String text,Runnable f){LinearLayout r=row(l);r.setMinimumHeight(dp(62));r.setOnClickListener(v->f.run());r.setFocusable(true);LinearLayout c=column();flex(r,c);txt(c,title,16,INK,true);if(!text.isEmpty())txt(c,text,13,SUB,false);txt(r,"\u203a",26,MINT,false);}

    void show(int selected){
        if(target!=null)address=val(target);
        if(tab==2&&selected!=2)cancelTest();
        tab=selected;bar.removeAllViews();page.removeAllViews();target=null;plot=null;
        for(int i=0;i<TABS.length;i++){int index=i,color=i==tab?MINT:SUB;LinearLayout c=column();c.setGravity(Gravity.CENTER);c.setPadding(0,dp(8),0,dp(9));
            c.addView(new Mark(i,color),new LinearLayout.LayoutParams(dp(26),dp(26)));space(c,3);txt(c,TABS[i],12,color,i==tab).setGravity(Gravity.CENTER_HORIZONTAL);
            c.setContentDescription(TABS[i]);c.setSelected(i==tab);c.setFocusable(true);c.setOnClickListener(v->show(index));flex(bar,c);}
        JSONArray all=list();chosen=all.optJSONObject(0);
        for(int i=0;i<all.length();i++){JSONObject p=all.optJSONObject(i);if(p!=null&&p.optString("id").equals(prefs.getString("chosen","")))chosen=p;}
        if(tab==0)home();else if(tab==1)profiles(all);else if(tab==2)tools();else settings();
        space(page,20);scroll.scrollTo(0,0);render(CaptureSession.sample(Diagnostics.READ));
    }
    void refresh(){show(tab);}

    /** Tab icons */
    private final class Mark extends View {
        final int kind,color;
        Mark(int kind,int color){super(PocketVpnActivity.this);this.kind=kind;this.color=color;}
        @Override protected void onDraw(Canvas c){
            c.scale(getWidth()/26f,getHeight()/26f);Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(1.9f);p.setStrokeCap(Paint.Cap.ROUND);p.setColor(color);
            if(kind==0){c.drawArc(4,4,22,22,-57,294,false,p);c.drawLine(13,2,13,12,p);}
            if(kind==1)for(int y=4;y<=15;y+=11){c.drawRoundRect(3,y,23,y+7,2,2,p);c.drawPoint(7,y+3.5f,p);}
            if(kind==2)c.drawLines(new float[]{2,14,7,14,7,14,11,4,11,4,15,22,15,22,19,12,19,12,24,12},p);
            if(kind==3)for(int i=0;i<3;i++){int x=i==1?17:9,y=i*8+5;c.drawLine(3,y,x-3,y,p);c.drawLine(x+3,y,23,y,p);c.drawCircle(x,y,2.6f,p);}
        }
    }
    /** Connect button: green when connected, blue when idle, amber for anything else */
    private final class Dial extends View {
        Dial(){super(PocketVpnActivity.this);}
        @Override protected void onDraw(Canvas c){
            float x=getWidth()/2f,y=getHeight()/2f,s=(Math.min(x,y)-dp(3))/100f;c.translate(x,y);c.scale(s,s);
            int color=online()?MINT:idle()?BLUE:AMBER,clear=color&0xffffff;Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
            p.setShader(new RadialGradient(0,0,100,new int[]{color,0x33000000|clear,clear},new float[]{0,.65f,1},Shader.TileMode.CLAMP));c.drawCircle(0,0,100,p);p.setShader(null);
            p.setStrokeWidth(1.7f);for(int i=0;i<72;i++){boolean major=i%6==0;p.setColor(major?color:LINE);c.drawLine(0,-96,0,major?-86:-91,p);c.rotate(5);}
            p.setColor(CARD);c.drawCircle(0,0,74,p);p.setColor(color);p.setStyle(Paint.Style.STROKE);c.drawCircle(0,0,74,p);
            p.setStrokeCap(Paint.Cap.ROUND);p.setStrokeWidth(5);c.drawArc(-26,-23,26,29,-55,290,false,p);c.drawLine(0,-30,0,0,p);
        }
    }
    boolean online(){return PocketSession.state.equals("Connected");}
    boolean idle(){return PocketSession.state.equals("Disconnected");}
    private static String mode(JSONObject j){return AutoSetup.AUTO.equals(j.optString("ike_proposal"))?"Auto detect":"IKEv"+j.optInt("ike_version",2);}

    private void home(){
        LinearLayout r=row(page);r.addView(new Mark(0,MINT),new LinearLayout.LayoutParams(dp(31),dp(31)));flex(r,label("  IPsec Pocket",21,INK,true));
        TextView version=txt(r,"v"+BuildConfig.VERSION_NAME,12,MINT,true);version.setBackground(bg(TINT,8));pad(version,6);space(page,16);
        stateText=txt(page,"",23,INK,true);stateText.setGravity(Gravity.CENTER);elapsed=txt(page,"",14,SUB,false);elapsed.setGravity(Gravity.CENTER);
        power=new Dial();power.setFocusable(true);power.setOnClickListener(v->toggle());page.addView(power,new LinearLayout.LayoutParams(-1,dp(190)));
        action=txt(page,"",16,MINT,true);action.setGravity(Gravity.CENTER);action.setOnClickListener(v->toggle());action.setMinimumHeight(dp(40));
        LinearLayout p=panel();eyebrow(p,"VPN PROFILE");connection=txt(p,"",18,INK,true);space(p,3);caption=txt(p,"",14,SUB,false);p.setOnClickListener(v->show(1));p.setFocusable(true);
        traffic();link(panel(),"Troubleshooting","Latency, packet loss and PCAP",()->show(2));
    }
    private void toggle(){
        if(!idle()){if(!PocketSession.state.equals("Disconnecting"))startService(new Intent(this,CharonVpnService.class).setAction(PocketSession.STOP));}
        else if(chosen==null)edit(new JSONObject(),false);else connectStored(chosen);
    }
    private void profiles(JSONArray all){
        header("Profiles","Select a gateway for your next connection.");
        ProfileImport.addButtons(page,btn("+   New VPN profile",()->edit(new JSONObject(),false),true));
        if(all.length()==0)txt(panel(),"No profiles saved. Add the gateway and authentication details from your VPN administrator.",15,SUB,false);
        for(int i=0;i<all.length();i++){JSONObject j=all.optJSONObject(i);if(j==null)continue;boolean selected=chosen!=null&&j.optString("id").equals(chosen.optString("id"));
            LinearLayout p=panel();eyebrow(p,(selected?"SELECTED   \u2022   ":"")+mode(j));space(p,7);txt(p,j.optString("name"),20,INK,true);txt(p,j.optString("gateway"),15,SUB,false);
            link(p,"Configuration",j.optString("routes").isEmpty()?"Full tunnel":"Split tunnel",()->details(j));
            LinearLayout r=row(p);flex(r,btn(selected?"Home":"Select",()->{prefs.edit().putString("chosen",j.optString("id")).apply();show(0);},!selected));gap(r,6);
            flex(r,btn("Edit",()->edit(j,false),false));gap(r,6);
            flex(r,btn("Delete",()->new AlertDialog.Builder(this).setTitle("Delete profile?").setMessage(j.optString("name")).setNegativeButton("Cancel",null).setPositiveButton("Delete",(d,w)->remove(j)).show(),false));}
    }
    private void details(JSONObject j){
        StringBuilder b=new StringBuilder();
        for(String k:new String[]{"gateway","type","ike_proposal","esp_proposal","dns","routes","mtu","dpd","port"}){String v=j.optString(k);b.append(k.replace('_',' ').toUpperCase(Locale.US)).append('\n').append(v.isEmpty()?k.equals("routes")?"Full tunnel":"Automatic":v).append("\n\n");}
        new AlertDialog.Builder(this).setTitle("Configured settings").setMessage(b).setPositiveButton("Done",null).show();
    }
    private void settings(){
        header("Settings","IPsec Pocket \u2022 "+BuildConfig.VERSION_NAME);
        LinearLayout p=panel();eyebrow(p,"APPEARANCE");Switch night=new Switch(this);night.setTextColor(INK);night.setText("Dark mode");night.setChecked(dark);night.setMinimumHeight(dp(56));p.addView(night);
        night.setOnCheckedChangeListener((v,on)->{prefs.edit().putBoolean("night",on).apply();recreate();});
        p=panel();eyebrow(p,"SECURITY");link(p,"Trusted CA certificates","View or import a certificate",()->startActivity(new Intent(this,TrustedCertificatesActivity.class)));
        link(p,"Android VPN settings","Manage system VPN permissions",()->{try{startActivity(new Intent("android.settings.VPN_SETTINGS"));}catch(Exception e){toast("Open VPN in Android Settings.");}});
        p=panel();eyebrow(p,"PRIVACY");space(p,8);txt(p,"Profiles stay on this device. Saving passwords and keys is optional. Saved secrets are encrypted with Android Keystore. Logs and captures may reveal network details.",15,SUB,false);
        link(p,"Privacy policy","",()->document("Privacy policy","PRIVACY.txt"));
        link(p,"Connection log","Review VPN events",()->startActivity(new Intent(this,LogActivity.class)));
        p=panel();eyebrow(p,"OPEN SOURCE");space(p,8);txt(p,"IPsec Pocket is free software under the GNU General Public License, version 2 or later. It is built on strongSwan 6.0.6 and OpenSSL 3.5.10, comes with no warranty, and is not affiliated with either project. You are entitled to the source code of this version.",15,SUB,false);
        link(p,"Source code",SOURCE.substring(8),()->{try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(SOURCE)));}catch(Exception e){toast(SOURCE);}});
        link(p,"GNU GPL version 2","",()->document("GNU GPL version 2","licenses/COPYING"));link(p,"strongSwan license","",()->document("strongSwan license","licenses/strongSwan.txt"));link(p,"OpenSSL license","",()->document("OpenSSL license","licenses/OpenSSL.txt"));
    }
    private void document(String title,String asset){String text;try(java.io.InputStream in=getAssets().open(asset);Scanner s=new Scanner(in,"UTF-8").useDelimiter("\\A")){text=s.hasNext()?s.next():"";}catch(java.io.IOException e){toast("Unable to open the license.");return;}
        ScrollView v=new ScrollView(this);TextView t=label(text,12,NAVY,false);t.setTypeface(Typeface.MONOSPACE);pad(t,16);v.addView(t);new AlertDialog.Builder(this).setTitle(title).setView(v).setPositiveButton("Close",null).show();}
    private void traffic(){
        LinearLayout p=panel();eyebrow(p,"LIVE TRAFFIC   /   60 S");space(p,12);LinearLayout r=row(p),a=column(),b=column();flex(r,a);flex(r,b);
        txt(a,"\u2193  Download",13,MINT,true);txt(b,"\u2191  Upload",13,BLUE,true);rateD=txt(a,"\u2014",18,INK,true);rateU=txt(b,"\u2014",18,INK,true);
        plot=new Plot();p.addView(plot,new LinearLayout.LayoutParams(-1,dp(84)));volume=txt(p,"",12,SUB,false);
    }
    private final class Plot extends View {
        Plot(){super(PocketVpnActivity.this);}
        @Override protected void onDraw(Canvas c){
            float w=getWidth(),h=getHeight()-dp(7),max=.01f;for(int i=0;i<60;i++)max=Math.max(max,Math.max(down[i],up[i]));
            Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);p.setColor(LINE);p.setStrokeWidth(dp(1));for(int i=1;i<=4;i++)c.drawLine(0,i*h/4,w,i*h/4,p);
            for(float[] v:new float[][]{down,up}){int color=v==down?MINT:BLUE,clear=color&0xffffff;Path line=new Path();
                for(int i=0;i<60;i++){float y=h-(h-dp(9))*v[i]/max;if(i==0)line.moveTo(0,y);else line.lineTo(i*w/59,y);}
                p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(dp(2));p.setColor(color);c.drawPath(line,p);
                line.lineTo(w,h);line.lineTo(0,h);line.close();p.setStyle(Paint.Style.FILL);p.setShader(new LinearGradient(0,0,0,h,0x55000000|clear,clear,Shader.TileMode.CLAMP));c.drawPath(line,p);p.setShader(null);}
        }
    }
    static String rate(float mbps){return mbps<1?String.format(Locale.US,"%.1f kbps",mbps*1000):String.format(Locale.US,"%.2f Mbps",mbps);}
    private void update(){
        handler.removeCallbacks(tick);long now=SystemClock.elapsedRealtime();long[] n=CaptureSession.sample(Diagnostics.READ);
        if(last==null||last[Diagnostics.GENERATION]!=n[Diagnostics.GENERATION]||!online()){
            if(last!=null&&last[Diagnostics.GENERATION]!=n[Diagnostics.GENERATION]){cancelTest();result=NO_SAMPLES;}
            Arrays.fill(down,0);Arrays.fill(up,0);
        }else if(now>time){System.arraycopy(down,1,down,0,59);System.arraycopy(up,1,up,0,59);down[59]=(n[Diagnostics.RX]-last[Diagnostics.RX])*.008f/(now-time);up[59]=(n[Diagnostics.TX]-last[Diagnostics.TX])*.008f/(now-time);}
        last=n;time=now;render(n);handler.postDelayed(tick,1000);
    }
    /** Address the gateway assigned to this phone */
    private String localIP(){
        try{NetworkInterface i=NetworkInterface.getByName(Diagnostics.device());if(i!=null)for(InetAddress a:Collections.list(i.getInetAddresses()))if(a instanceof Inet4Address)return a.getHostAddress();}catch(Exception ignored){}
        return "";
    }
    private void render(long[] n){
        boolean on=online(),off=idle(),cut=PocketSession.interrupted();
        if(tab==0){
            String s=PocketSession.state;stateText.setText(PocketSession.status());stateText.setTextColor(cut?AMBER:INK);
            long t=Math.max(0,SystemClock.elapsedRealtime()-PocketSession.since)/1000;String ip=on?localIP():"";
            elapsed.setText(on?String.format(Locale.US,"%02d:%02d:%02d",t/3600,t/60%60,t%60)+(ip.isEmpty()?"":"   \u2022   "+ip):off?"No active tunnel":cut?"Not passing traffic. Reconnects on its own.":PocketSession.name);
            String next=off?chosen==null?"Create your first profile":"Connect":on||cut?"Disconnect":s.startsWith("Failed")?"Reset connection":s.equals("Disconnecting")?"Disconnecting\u2026":"Cancel connection";
            action.setText(next);power.setContentDescription(next);power.invalidate();
            connection.setText(!off?PocketSession.name:chosen==null?"Add a gateway  +":chosen.optString("name")+"   \u203a");
            caption.setText(!off?"Next profile  \u2022  "+(chosen==null?"None":chosen.optString("name")):chosen==null?"Set up IKEv1 or IKEv2":chosen.optString("gateway")+"  \u2022  "+mode(chosen));
        }
        if(plot!=null){rateD.setText(on?rate(down[59]):"\u2014");rateU.setText(on?rate(up[59]):"\u2014");plot.invalidate();
            volume.setText(on?String.format(Locale.US,"Received %.2f MB   \u2022   Sent %.2f MB",n[Diagnostics.RX]/1e6,n[Diagnostics.TX]/1e6):"Connect to see traffic through this VPN.");}
        if(tab==2){
            boolean recording=n[Diagnostics.ACTIVE]!=0,any=n[Diagnostics.COUNT]>0;rec.setText(recording?"Stop capture":"Start capture");
            capText.setText((recording?"Recording   \u2022   "+Math.max(0,CaptureSession.until-SystemClock.elapsedRealtime()+999)/1000+" s left   \u2022   ":"")+n[Diagnostics.COUNT]+" packets");
            enable(rec,recording||on&&!any);enable(saveCap,!recording&&any);enable(wipe,!recording&&any);
            run.setText(testing?"Cancel test":"Run 10 pings");enable(run,on||testing);target.setEnabled(!testing);pingInfo.setText(result);
        }
    }
    private void enable(Button b,boolean on){b.setEnabled(on);b.setAlpha(on?1:.46f);}
    private void tools(){
        header("Tools","Inspect the tunnel and troubleshoot connectivity.");traffic();
        LinearLayout p=panel();eyebrow(p,"LATENCY & PACKET LOSS");space(p,8);txt(p,"Use a VPN host that responds to ICMP. A blocked ping may look like packet loss.",14,SUB,false);
        target=new EditText(this);target.setHint("Internal IPv4 address");target.setText(address);target.setHintTextColor(SUB);target.setTextColor(INK);target.setSingleLine(true);target.setInputType(InputType.TYPE_CLASS_PHONE);target.setBackgroundTintList(ColorStateList.valueOf(SUB));p.addView(target);
        pingInfo=txt(p,result,16,INK,true);space(p,12);run=btn("Run 10 pings",()->{if(testing)cancelTest();else ping();render(CaptureSession.sample(Diagnostics.READ));},true);p.addView(run);
        p=panel();eyebrow(p,"PCAP   /   HEADERS ONLY");space(p,7);capText=txt(p,"",19,INK,true);space(p,6);
        txt(p,"IP and basic TCP/UDP headers in both directions. Addresses and ports are sensitive. Runs in background. Stops at 60 seconds or 5,000 packets.",14,SUB,false);space(p,12);
        rec=btn("Start capture",()->render(CaptureSession.sample(CaptureSession.sample(Diagnostics.READ)[Diagnostics.ACTIVE]!=0?Diagnostics.STOP:Diagnostics.START)),true);p.addView(rec);space(p,8);
        LinearLayout r=row(p);saveCap=btn("Export PCAP",()->CaptureExport.start(this),false);wipe=btn("Clear",()->render(CaptureSession.sample(Diagnostics.CLEAR)),false);flex(r,saveCap);gap(r,7);flex(r,wipe);
        link(panel(),"Connection log","View tunnel events",()->startActivity(new Intent(this,LogActivity.class)));
    }
    private void cancelTest(){token++;if(pingProc!=null)pingProc.destroy();pingProc=null;if(testing)result="Test cancelled";testing=false;}
    static boolean unicast(String ip){return Patterns.IP_ADDRESS.matcher(ip).matches()&&!ip.contains(":")&&!ip.startsWith("127.")&&!ip.startsWith("0.")&&Integer.parseInt(ip.split("\\.")[0])<224;}
    /** Summary of the output of the system's ping tool */
    static String parse(String out){
        Matcher m=Pattern.compile("(\\d+) packets transmitted,\\s*(\\d+) (?:packets )?received").matcher(out);
        if(!m.find())return "Ping unavailable. Check device permissions and VPN routes.";
        int sent=Integer.parseInt(m.group(1)),got=Integer.parseInt(m.group(2)),n=0;if(sent==0)return "No probes sent";
        double sum=0,jitter=0,before=0;m=Pattern.compile("time[=<]([0-9.]+)").matcher(out);
        while(m.find()){double t=Double.parseDouble(m.group(1));if(n++>0)jitter+=Math.abs(t-before);sum+=t;before=t;}
        return String.format(Locale.US,"%d/%d replies   \u2022   %.0f%% loss",got,sent,(sent-got)*100.0/sent)+(n>0?String.format(Locale.US,"\nAvg %.1f ms",sum/n):"")+(n>1?String.format(Locale.US,"   \u2022   Jitter %.1f ms",jitter/(n-1)):"");
    }
    /** Pings through the tunnel. The app itself is excluded from the VPN, so ping has to be bound to its interface. */
    private void ping(){
        String host=val(target),device=Diagnostics.device();
        if(!unicast(host)){target.setError("Enter a unicast IPv4 address");return;}
        if(device.isEmpty()||!online()){toast("No active VPN interface");return;}
        int id=++token;long tunnel=CaptureSession.sample(Diagnostics.READ)[Diagnostics.GENERATION];testing=true;result="Testing "+host+" via "+device+"\u2026";
        new Thread(()->{String text;
            try{ProcessBuilder b=new ProcessBuilder("/system/bin/ping","-n","-I",device,"-c","10","-W","2","-w","15",host).redirectErrorStream(true);b.environment().put("LC_ALL","C");
                java.lang.Process p=b.start();handler.post(()->{if(id==token)pingProc=p;else p.destroy();});
                StringBuilder out=new StringBuilder();try(BufferedReader in=new BufferedReader(new InputStreamReader(p.getInputStream()))){String line;while((line=in.readLine())!=null)out.append(line).append('\n');}
                p.waitFor();text=parse(out.toString());
            }catch(Exception e){text="Ping unavailable on this phone";}
            String done=text;handler.post(()->{if(id!=token)return;testing=false;pingProc=null;long[] n=CaptureSession.sample(Diagnostics.READ);
                result=online()&&n[Diagnostics.GENERATION]==tunnel?host+" \u2022 "+device+"\n"+done:"Tunnel changed. Run again.";render(n);});
        },"ping").start();
    }
    private EditText field(LinearLayout l,String label,String value,boolean secret){l.addView(label(label,14,NAVY,true));EditText e=new EditText(this);e.setTextColor(NAVY);e.setHintTextColor(MUTED);e.setTextSize(16);e.setSingleLine(true);e.setInputType(secret?InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD:InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);e.setText(value);e.setSelectAllOnFocus(false);l.addView(e,new LinearLayout.LayoutParams(-1,-2));space(l,5);return e;}
    private String val(EditText e){return e.getText().toString().trim();}
    private String raw(EditText e){return e.getText().toString();}
    private CheckBox check(LinearLayout l,String s,boolean b){CheckBox c=new CheckBox(this);c.setText(s);c.setTextColor(NAVY);c.setChecked(b);l.addView(c);return c;}
    private Spinner spin(LinearLayout l,String label,String[] values,int selected){l.addView(label(label,14,NAVY,true));Spinner s=new Spinner(this);ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,values);s.setAdapter(a);s.setSelection(Math.max(0,selected));l.addView(s,new LinearLayout.LayoutParams(-1,dp(48)));return s;}
    private void section(LinearLayout l,String s){space(l,15);l.addView(label(s,20,TEAL,true));space(l,5);}
    private int index(String[] a,String v){for(int i=0;i<a.length;i++)if(a[i].equals(v))return i;return 0;}
    private final String[] TYPES={"ikev2-psk","ikev2-eap","ikev2-psk-eap","ikev2-cert","ikev2-cert-eap","ikev2-eap-tls","ikev1-psk","ikev1-xauth-psk","ikev1-cert","ikev1-xauth-cert"};
    private final String[] AUTH={"IKEv2 · Pre-shared key","IKEv2 · EAP (server certificate)","IKEv2 · PSK + EAP","IKEv2 · Client certificate","IKEv2 · Certificate + EAP","IKEv2 · EAP-TLS","IKEv1 · Pre-shared key","IKEv1 · PSK + XAuth","IKEv1 · Client certificate","IKEv1 · Certificate + XAuth"};
    private void proposal(LinearLayout l,EditText target,boolean esp){
        String[] enc={"aes256","aes192","aes128","aes256gcm16","aes128gcm16","chacha20poly1305","3des"};
        String[] hash={"sha256","sha384","sha512","sha1","md5"};
        String[] dh={"modp2048","ecp384","ecp256","ecp521","modp3072","modp4096","modp6144","modp8192","curve25519","curve448","modp1536","modp1024","modp768","modp2048s224","modp2048s256","modp1024s160","none"};
        String[] dhNames={"14 · MODP 2048","20 · ECP 384","19 · ECP 256","21 · ECP 521","15 · MODP 3072","16 · MODP 4096","17 · MODP 6144","18 · MODP 8192","31 · Curve25519","32 · Curve448","5 · MODP 1536 (legacy)","2 · MODP 1024 (legacy)","1 · MODP 768 (legacy)","23 · MODP 2048/224","24 · MODP 2048/256","22 · MODP 1024/160","No PFS (ESP only)"};
        Spinner e=spin(l,"Encryption",enc,0),h=spin(l,"Integrity / PRF",hash,0),d=spin(l,esp?"PFS / DH group":"DH group",dhNames,0);
        ProposalFix.bind(enc,e,hash,h,dh,d,esp,target);
        Runnable set=()->{String cipher=enc[e.getSelectedItemPosition()],integrity=hash[h.getSelectedItemPosition()],group=dh[d.getSelectedItemPosition()];
            if(!esp&&group.equals("none")){toast("Phase 1 requires a DH group.");return;}
            boolean aead=cipher.contains("gcm")||cipher.contains("poly1305");String p=cipher+(aead?(esp?"":"-prf"+integrity):"-"+integrity)+(group.equals("none")?"":"-"+group);target.setText(p);};
        l.addView(button("Use selected proposal",set));l.addView(button("Add selected proposal",()->{String old=val(target);set.run();String next=val(target);if(!old.isEmpty()&&!old.equals(next))target.setText(old+","+next);}));
    }
    private void edit(JSONObject old,boolean connect){JSONObject sec;try{sec=decrypt(old);}catch(Exception e){sec=new JSONObject();toast("Saved credentials unavailable. Re-enter them.");}
        ScrollView scroll=new ScrollView(this);LinearLayout l=column();pad(l,18);scroll.addView(l);
        EditText name=field(l,"Profile name",old.optString("name"),false),gateway=field(l,"Gateway hostname / IP",old.optString("gateway"),false);
        Spinner auth=spin(l,"IKE version and authentication",AUTH,index(TYPES,old.optString("type")));
        CheckBox ag=check(l,"IKEv1 Aggressive mode (legacy; PSK exposure risk)",old.optBoolean("aggressive"));
        section(l,"Credentials & identities");
        EditText user=field(l,"Username (XAuth / EAP)",old.optString("username"),false),pw=field(l,"Password",sec.optString("password"),true),psk=field(l,"Pre-shared key",sec.optString("psk"),true);
        CheckBox reveal=check(l,"Show password and pre-shared key",false);reveal.setOnCheckedChangeListener((b,on)->{for(EditText e:new EditText[]{pw,psk}){ProfileExport.maskInput(e,InputType.TYPE_CLASS_TEXT|(on?InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD:InputType.TYPE_TEXT_VARIATION_PASSWORD));e.setSelection(e.length());}});
        CheckBox remember=check(l,"Remember secrets (Android Keystore encryption)",!old.optString("secret").isEmpty());
        EditText local=field(l,"Local IKE ID (optional)",old.optString("local_id"),false),remote=field(l,"Remote IKE ID (defaults to gateway)",old.optString("remote_id"),false);
        String[] alias={old.optString("alias")};TextView chosen=label(alias[0].isEmpty()?"No client certificate selected":alias[0],14,MUTED,false);l.addView(chosen);
        l.addView(button("Select Android client certificate",()->KeyChain.choosePrivateKeyAlias(this,a->runOnUiThread(()->{if(a!=null){alias[0]=a;chosen.setText(a);}}),null,null,null,-1,alias[0])));
        section(l,"Phase 1 · IKE proposal");
        EditText ike=field(l,"Proposal list (comma-separated)",old.optString("ike_proposal","aes256-sha256-modp2048"),false);proposal(l,ike,false);
        EditText il=field(l,"IKE lifetime in seconds",old.optString("ike_lifetime","28800"),false);
        section(l,"Phase 2 · ESP proposal");
        EditText esp=field(l,"Proposal list (comma-separated)",old.optString("esp_proposal","aes256-sha256-modp2048"),false);proposal(l,esp,true);
        EditText el=field(l,"ESP lifetime in seconds",old.optString("esp_lifetime","3600"),false);
        section(l,"Network & advanced");
        CheckBox enc=check(l,"Force UDP encapsulation (NAT-T)",old.optBoolean("force_encap",true)),frag=check(l,"IKE fragmentation",old.optBoolean("fragmentation",true)),mob=check(l,"MOBIKE (IKEv2)",old.optBoolean("mobike",true)),ip6=check(l,"Request IPv6 virtual address",old.optBoolean("ipv6",false));
        EditText port=field(l,"IKE UDP port",old.optString("port","500"),false),dpd=field(l,"DPD interval (seconds, 0 disables)",old.optString("dpd","30"),false),timeout=field(l,"IKEv1 DPD timeout (seconds)",old.optString("dpd_timeout","120"),false),nat=field(l,"NAT keepalive (seconds)",old.optString("nat_keepalive","20"),false),mtu=field(l,"Tunnel MTU",old.optString("mtu","1400"),false),dns=field(l,"Override DNS IPs (space-separated; optional)",old.optString("dns"),false),routes=field(l,"IPv4 split routes (space-separated CIDRs; blank = full tunnel)",old.optString("routes"),false);
        AlertDialog.Builder builder=new AlertDialog.Builder(this).setTitle(connect?"Connect to profile":"VPN profile").setNegativeButton("Cancel",null).setPositiveButton(connect?"Connect":"Save",null);
        AlertDialog dialog=AutoSetup.prepare(builder,scroll).create();
        ProfileExport.guardDialog(dialog.getWindow(),WindowManager.LayoutParams.FLAG_SECURE);dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        dialog.setOnShowListener(x->dialog.getButton(-1).setOnClickListener(v->{try{
            String type=TYPES[auth.getSelectedItemPosition()];int version=type.startsWith("ikev1")?1:2;
            if(val(name).isEmpty()||val(gateway).isEmpty()||!val(gateway).matches("[A-Za-z0-9.:%_-]+"))throw new IllegalArgumentException("Enter a profile name and gateway hostname/IP.");
            String ikeList=ProposalFix.value(ike),espList=ProposalFix.value(esp);
            if(!ikeList.matches("[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*")||!espList.matches("[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*"))throw new IllegalArgumentException("Invalid proposal syntax.");
            if(AutoSetup.AUTO.equals(ikeList)!=AutoSetup.AUTO.equals(espList))throw new IllegalArgumentException("Set both proposals, or turn on Auto detect.");
            if(connect||remember.isChecked())validateSecrets(type,val(user),raw(pw),raw(psk),alias[0]);
            JSONObject j=new JSONObject();j.put("id",old.optString("id",UUID.randomUUID().toString()));j.put("name",val(name));j.put("gateway",val(gateway));j.put("type",type);j.put("ike_version",version);j.put("username",val(user));j.put("local_id",val(local));j.put("remote_id",val(remote));j.put("alias",alias[0]);j.put("ike_proposal",ikeList);j.put("esp_proposal",espList);
            j.put("aggressive",ag.isChecked());j.put("force_encap",enc.isChecked());j.put("fragmentation",frag.isChecked());j.put("mobike",mob.isChecked());j.put("ipv6",ip6.isChecked());j.put("ike_lifetime",integer(il,300,604800));j.put("esp_lifetime",integer(el,60,604800));j.put("dpd",integer(dpd,0,3600));j.put("dpd_timeout",integer(timeout,1,7200));j.put("port",integer(port,1,65535));j.put("nat_keepalive",integer(nat,0,3600));j.put("mtu",integer(mtu,1280,1500));j.put("dns",val(dns));j.put("routes",val(routes));
            if(remember.isChecked()){JSONObject creds=new JSONObject();creds.put("password",raw(pw));creds.put("psk",raw(psk));j.put("secret",encrypt(creds,j.optString("id")));}save(j);dialog.dismiss();if(connect){j.put("password",raw(pw));j.put("psk",raw(psk));request(j);}
        }catch(Exception e){toast(e.getMessage()==null?"Unable to save profile":e.getMessage());}}));dialog.show();
    }
    private int integer(EditText e,int lo,int hi){try{int n=Integer.parseInt(val(e));if(n>=lo&&n<=hi)return n;}catch(Exception ignored){}throw new IllegalArgumentException("Numeric fields must be within "+lo+"–"+hi+".");}
    private void validateSecrets(String t,String u,String p,String s,String alias){if(t.contains("psk")&&s.isEmpty())throw new IllegalArgumentException("Enter a pre-shared key.");if((t.contains("xauth")||(t.contains("eap")&&!t.equals("ikev2-eap-tls")))&&(u.isEmpty()||p.isEmpty()))throw new IllegalArgumentException("Enter username and password.");if((t.contains("cert")||t.equals("ikev2-eap-tls"))&&alias.isEmpty())throw new IllegalArgumentException("Choose a client certificate.");}
    private void connectStored(JSONObject j){try{JSONObject s=decrypt(j);validateSecrets(j.optString("type"),j.optString("username"),s.optString("password"),s.optString("psk"),j.optString("alias"));JSONObject run=new JSONObject(j.toString());run.put("password",s.optString("password"));run.put("psk",s.optString("psk"));request(run);}catch(Exception e){edit(j,true);}}
    void request(JSONObject j){if(!PocketSession.state.equals("Disconnected")){toast("Disconnect the current session first.");return;}if(AutoSetup.begin(this,j))return;String p=j.optString("ike_proposal")+","+j.optString("esp_proposal");boolean legacy=j.optInt("ike_version")==1||p.matches(".*(3des|sha1|md5|modp768|modp1024|modp1536).*");if(legacy)new AlertDialog.Builder(this).setTitle("Legacy VPN settings").setMessage("IKEv1 and older cryptographic proposals can be less secure. Aggressive mode with a PSK is particularly vulnerable. Only continue for a gateway you trust.").setPositiveButton("Connect",(d,w)->permission(j)).setNegativeButton("Cancel",null).show();else permission(j);}
    private void permission(JSONObject j){new AlertDialog.Builder(this).setTitle("Connect to VPN?").setMessage("IPsec Pocket uses Android VPN access to route traffic through your chosen gateway. The gateway operator can see traffic as with any VPN. Profiles are stored on this phone; secrets are saved only if requested. No analytics or cloud account is included.").setPositiveButton("Continue",(d,w)->{queued=j;Intent i=VpnService.prepare(this);if(i!=null)startActivityForResult(i,100);else launch();}).setNegativeButton("Cancel",null).show();}
    @Override protected void onActivityResult(int r,int c,Intent d){super.onActivityResult(r,c,d);if(ProfileImport.result(this,r,c,d)||CaptureExport.result(this,r,c,d))return;if(r==100){if(c==RESULT_OK)launch();else{queued=null;toast("VPN permission not granted.");}}}
    private void launch(){if(queued==null)return;PocketSession.queue(queued);queued=null;startService(new Intent(this,CharonVpnService.class).setAction(PocketSession.START));show(0);}
}
