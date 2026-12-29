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

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.text.InputType;
import android.text.method.PasswordTransformationMethod;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;
import org.json.*;
import java.io.OutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.lang.ref.WeakReference;

public final class ProfileExport {
    private ProfileExport(){}
    public static final int REQUEST=12600;
    private static final int SECURE=WindowManager.LayoutParams.FLAG_SECURE;
    private static final String SECRET_TAG="profile-export-secret-field";
    private static WeakReference<Window> dialog=new WeakReference<>(null);
    private static String pending;
    private static final String[] POCKET={"id","name","gateway","type","ike_version","local_id","remote_id","ike_proposal","esp_proposal","aggressive","force_encap","fragmentation","mobike","ipv6","ike_lifetime","esp_lifetime","dpd","dpd_timeout","port","nat_keepalive","mtu","dns","routes"};
    public static JSONObject sanitize(JSONObject p)throws JSONException{
        JSONObject out=new JSONObject();
        for(String key:POCKET){
            Object val=p.opt(key);
            if(val instanceof String||val instanceof Number||val instanceof Boolean)out.put(key,val);
        }
        return out;
    }
    public static JSONObject build(JSONArray profiles,int which)throws JSONException{
        JSONArray arr=new JSONArray();
        for(int i=0;i<profiles.length();i++){
            if(which>=0&&which!=i)continue;JSONObject p=profiles.optJSONObject(i);
            if(p!=null)arr.put(sanitize(p));
        }
        return new JSONObject().put("schema","vpn-profile-export").put("version",1)
            .put("app","IPsec Pocket").put("credentials_included",false).put("profiles",arr);
    }
    public static void addPocketButton(LinearLayout root,View original){
        root.addView(original);
        if(!(root.getContext() instanceof Activity))return;
        Activity a=(Activity)root.getContext();
        Button b=new Button(a);b.setText("Export VPN profiles");b.setAllCaps(false);root.addView(b);
        b.setOnClickListener(v->{try{
            JSONArray p=new JSONArray(a.getSharedPreferences("pocket_profiles",Activity.MODE_PRIVATE).getString("profiles","[]"));
            choose(a,p);
        }catch(Exception e){notice(a,"Unable to read saved profiles.");}});
    }
    public static void choose(Activity a,JSONArray profiles){
        if(profiles.length()==0){notice(a,"No saved VPN profiles to export.");return;}
        String[] labels=new String[profiles.length()+1];labels[0]="All VPN profiles";
        for(int i=0;i<profiles.length();i++){
            JSONObject p=profiles.optJSONObject(i);labels[i+1]=p==null?"Profile "+(i+1):p.optString("name","Profile "+(i+1));
        }
        new AlertDialog.Builder(a).setTitle("Export VPN profiles")
            .setItems(labels,(d,n)->new AlertDialog.Builder(a).setTitle("Export configuration?")
                .setMessage("The JSON includes gateway and VPN parameters, including internal network details. Usernames, passwords, pre-shared keys, tokens and encrypted credential blobs are excluded. Save it somewhere you trust.")
                .setNegativeButton("Cancel",null).setPositiveButton("Choose file",(x,w)->start(a,profiles,n-1)).show())
            .setNegativeButton("Cancel",null).show();
    }
    private static void start(Activity a,JSONArray profiles,int which){
        try{
            pending=build(profiles,which).toString(2);
            Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);i.setType("application/json");
            i.putExtra(Intent.EXTRA_TITLE,"IPsec_Pocket_profiles.json");
            a.startActivityForResult(i,REQUEST);
        }catch(Exception e){pending=null;notice(a,"Unable to open the export file picker.");}
    }
    public static boolean result(Activity a,int request,int result,Intent data){
        if(request!=REQUEST)return false;
        String content=pending;pending=null;
        if(result!=Activity.RESULT_OK||data==null||data.getData()==null)return true;
        if(content==null){notice(a,"Export expired. Please start the export again.");return true;}
        Uri uri=data.getData();
        new Thread(()->{
            try(OutputStream out=a.getContentResolver().openOutputStream(uri,"wt")){
                if(out==null)throw new IOException("No output stream");
                out.write(content.getBytes(StandardCharsets.UTF_8));out.flush();
            }catch(Exception e){a.runOnUiThread(()->notice(a,"Export failed. Choose another location and retry."));return;}
            a.runOnUiThread(()->notice(a,"VPN profile export saved."));
        },"profile-export").start();
        return true;
    }
    private static void notice(Activity a,String text){Toast.makeText(a,text,Toast.LENGTH_LONG).show();}
    // Activity is normally screenshot-capable. Profile dialog is protected only during explicit reveal.
    public static void allowScreen(Window w,int flags){w.clearFlags(SECURE);}
    public static void guardDialog(Window w,int flags){dialog=new WeakReference<>(w);w.clearFlags(SECURE);}
    private static boolean isVisible(EditText e){
        return SECRET_TAG.equals(e.getTag())&&(e.getTransformationMethod()==null||(e.getInputType()&InputType.TYPE_MASK_VARIATION)==InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)&&e.isShown();
    }
    private static boolean containsVisible(View v){
        if(v instanceof EditText)return isVisible((EditText)v);
        if(v instanceof ViewGroup){ViewGroup g=(ViewGroup)v;for(int i=0;i<g.getChildCount();i++)if(containsVisible(g.getChildAt(i)))return true;}
        return false;
    }
    private static Window windowFor(EditText field){
        Window d=dialog.get();
        if(d!=null&&d.getDecorView().getRootView()==field.getRootView())return d;
        if(field.getContext() instanceof Activity)return ((Activity)field.getContext()).getWindow();
        return d;
    }
    public static void resetWindow(Window w){w.clearFlags(SECURE);}
    public static void reveal(EditText field,boolean show){
        Window w=windowFor(field);field.setTag(SECRET_TAG);
        if(show&&w!=null)w.addFlags(SECURE);
        field.setTransformationMethod(show?null:PasswordTransformationMethod.getInstance());
        if(!show&&w!=null)field.post(()->{if(!containsVisible(w.getDecorView()))w.clearFlags(SECURE);});
    }
    public static void maskInput(EditText field,int type){
        Window w=windowFor(field);field.setTag(SECRET_TAG);
        boolean show=(type&InputType.TYPE_MASK_VARIATION)==InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
        if(show&&w!=null)w.addFlags(SECURE);
        field.setInputType(type);
        if(!show&&w!=null)field.post(()->{if(!containsVisible(w.getDecorView()))w.clearFlags(SECURE);});
    }
}
