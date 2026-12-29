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
import android.content.SharedPreferences;
import android.net.Uri;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.Toast;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class ProfileImport {
    public static final int REQUEST=12601;
    private static final int MAX_BYTES=1024*1024,MAX_PROFILES=100;
    private static final Set<String> TYPES=new HashSet<>(Arrays.asList("ikev2-psk","ikev2-eap","ikev2-psk-eap","ikev2-cert","ikev2-cert-eap","ikev2-eap-tls","ikev1-psk","ikev1-xauth-psk","ikev1-cert","ikev1-xauth-cert"));
    private ProfileImport(){}
    public static void addButtons(LinearLayout root, View original) {
        ProfileExport.addPocketButton(root,original);
        if(!(root.getContext() instanceof Activity))return;
        Activity a=(Activity)root.getContext();
        Button b=new Button(a);b.setText("Import VPN profiles");b.setAllCaps(false);root.addView(b);
        b.setOnClickListener(v->open(a));
    }
    private static void open(Activity a){
        try{
            Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");i.putExtra(Intent.EXTRA_MIME_TYPES,new String[]{"application/json","text/plain","application/octet-stream"});
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            a.startActivityForResult(i,REQUEST);
        }catch(Exception e){notice(a,"Unable to open the import file picker.");}
    }
    public static boolean result(Activity a,int request,int result,Intent data){
        if(request!=REQUEST)return ProfileExport.result(a,request,result,data);
        if(result!=Activity.RESULT_OK||data==null||data.getData()==null)return true;
        final Uri uri=data.getData();
        new Thread(()->{
            try{
                JSONArray validated=parse(read(a,uri));
                a.runOnUiThread(()->{if(!a.isFinishing()&&!a.isDestroyed())confirm(a,validated);});
            }catch(Exception e){
                String msg=e instanceof IllegalArgumentException?e.getMessage():"The selected file could not be read as a VPN profile export.";
                a.runOnUiThread(()->notice(a,msg));
            }
        },"profile-import").start();
        return true;
    }
    private static String read(Activity a,Uri uri)throws IOException{
        try(InputStream in=a.getContentResolver().openInputStream(uri);ByteArrayOutputStream out=new ByteArrayOutputStream()){
            if(in==null)throw new IOException("Cannot open file");
            byte[] buf=new byte[8192];int n;
            while((n=in.read(buf))!=-1){if(out.size()+n>MAX_BYTES)throw new IllegalArgumentException("Profile file exceeds 1 MB.");out.write(buf,0,n);}
            String s=new String(out.toByteArray(),StandardCharsets.UTF_8);
            return s.startsWith("\uFEFF")?s.substring(1):s;
        }
    }
    public static JSONArray parse(String raw)throws JSONException {
        JSONObject doc=new JSONObject(raw);
        return validate(doc);
    }
    public static JSONArray validate(JSONObject doc)throws JSONException{
        if(!"vpn-profile-export".equals(doc.optString("schema"))||doc.optInt("version",-1)!=1)throw new IllegalArgumentException("Unsupported VPN profile file. Export it from IPsec Pocket.");
        if(!"IPsec Pocket".equals(doc.optString("app")))throw new IllegalArgumentException("This is not an IPsec Pocket export.");
        JSONArray profiles=doc.optJSONArray("profiles");
        if(profiles==null||profiles.length()==0||profiles.length()>MAX_PROFILES)throw new IllegalArgumentException("Select a file containing 1–100 VPN profiles.");
        JSONArray clean=new JSONArray();
        for(int i=0;i<profiles.length();i++){
            JSONObject p=profiles.optJSONObject(i);
            if(p==null)throw new IllegalArgumentException("Invalid profile "+(i+1)+". No profiles were imported.");
            try{clean.put(normalize(p));}
            catch(IllegalArgumentException e){throw new IllegalArgumentException("Profile "+(i+1)+": "+e.getMessage()+" No profiles were imported.");}
        }
        return clean;
    }
    private static String string(JSONObject p,String key,String fallback,int max,boolean required){
        Object o=p.opt(key);
        if(o==null||o==JSONObject.NULL){if(required)throw new IllegalArgumentException("Missing "+key+".");return fallback;}
        if(!(o instanceof String))throw new IllegalArgumentException("Invalid "+key+".");
        String s=((String)o).trim();
        if(s.length()>max||s.matches("(?s).*\\p{Cntrl}.*")||(required&&s.isEmpty()))throw new IllegalArgumentException("Invalid "+key+".");
        return s;
    }
    private static int number(JSONObject p,String key,int fallback,int min,int max){
        Object o=p.opt(key);if(o==null||o==JSONObject.NULL)return fallback;
        if(!(o instanceof Number))throw new IllegalArgumentException("Invalid "+key+".");
        double v=((Number)o).doubleValue();
        if((Double.isNaN(v)||Double.isInfinite(v))||v!=Math.rint(v)||v<min||v>max)throw new IllegalArgumentException("Invalid "+key+".");
        return (int)v;
    }
    private static boolean bool(JSONObject p,String key,boolean fallback){
        Object o=p.opt(key);if(o==null||o==JSONObject.NULL)return fallback;
        if(!(o instanceof Boolean))throw new IllegalArgumentException("Invalid "+key+".");return (Boolean)o;
    }
    public static JSONObject normalize(JSONObject p)throws JSONException{
        String name=string(p,"name","",128,true),gateway=string(p,"gateway","",253,true);
        if(!gateway.matches("[A-Za-z0-9.:%_-]+"))throw new IllegalArgumentException("Invalid gateway.");
        String type=string(p,"type","ikev2-psk",64,false);
        if(!TYPES.contains(type))throw new IllegalArgumentException("Unsupported authentication.");
        int version=number(p,"ike_version",type.startsWith("ikev1")?1:2,1,2);
        if((version==1)!=type.startsWith("ikev1"))throw new IllegalArgumentException("IKE version and authentication do not match.");
        String ike=string(p,"ike_proposal","aes256-sha256-modp2048",8192,false);
        String esp=string(p,"esp_proposal","aes256-sha256-modp2048",8192,false);
        if(!ike.matches("[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*")||!esp.matches("[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*")||"auto".equals(ike)!="auto".equals(esp))throw new IllegalArgumentException("Invalid IKE/ESP proposals.");
        String local=string(p,"local_id","",512,false),remote=string(p,"remote_id","",512,false);
        String routes=string(p,"routes","",4096,false);
        JSONObject q=new JSONObject().put("name",name).put("gateway",gateway).put("type",type)
            .put("ike_version",version).put("ike_proposal",ike).put("esp_proposal",esp)
            .put("local_id",local).put("remote_id",remote).put("routes",routes)
            .put("dns",string(p,"dns","",4096,false))
            .put("aggressive",bool(p,"aggressive",false)).put("force_encap",bool(p,"force_encap",true))
            .put("fragmentation",bool(p,"fragmentation",true)).put("mobike",bool(p,"mobike",true)).put("ipv6",bool(p,"ipv6",false))
            .put("ike_lifetime",number(p,"ike_lifetime",28800,300,604800)).put("esp_lifetime",number(p,"esp_lifetime",3600,60,604800))
            .put("dpd",number(p,"dpd",30,0,3600)).put("dpd_timeout",number(p,"dpd_timeout",120,1,7200))
            .put("port",number(p,"port",500,1,65535)).put("nat_keepalive",number(p,"nat_keepalive",20,0,3600))
            .put("mtu",number(p,"mtu",1400,1280,1500));
        // Deliberately do not carry IDs, credential containers, usernames, certificate aliases or any unknown fields.
        return q;
    }
    public static JSONArray merge(JSONArray existing,JSONArray incoming)throws JSONException{
        JSONArray out=new JSONArray();Set<String> names=new HashSet<>();
        for(int i=0;i<existing.length();i++){Object value=existing.opt(i);out.put(value);if(value instanceof JSONObject)names.add(((JSONObject)value).optString("name").toLowerCase(Locale.ROOT));}
        for(int i=0;i<incoming.length();i++){
            JSONObject p=incoming.getJSONObject(i);String base=p.optString("name"),name=base;int suffix=1;
            while(names.contains(name.toLowerCase(Locale.ROOT))){name=base+(suffix==1?" (imported)":" (imported "+suffix+")");suffix++;}
            names.add(name.toLowerCase(Locale.ROOT));
            JSONObject copy=new JSONObject();Iterator<String> keys=p.keys();while(keys.hasNext()){String k=keys.next();copy.put(k,p.opt(k));}copy.put("id",UUID.randomUUID().toString()).put("name",name);
            out.put(copy);
        }
        return out;
    }
    private static void confirm(Activity a,JSONArray profiles){
        StringBuilder msg=new StringBuilder("Add "+profiles.length()+" VPN profile(s)?\n\n");
        for(int i=0;i<Math.min(profiles.length(),12);i++){JSONObject p=profiles.optJSONObject(i);msg.append("• ").append(p.optString("name")).append(" — ").append(p.optString("gateway")).append("\n");}
        if(profiles.length()>12)msg.append("… and ").append(profiles.length()-12).append(" more\n");
        msg.append("\nExisting profiles and credentials will not be replaced. Duplicate names are renamed. Re-enter passwords, PSKs, usernames and select any required certificates before connecting.");
        new AlertDialog.Builder(a).setTitle("Import VPN profiles").setMessage(msg.toString()).setNegativeButton("Cancel",null)
            .setPositiveButton("Import",(d,w)->save(a,profiles)).show();
    }
    private static void save(Activity a,JSONArray profiles){
        try{
            SharedPreferences prefs=a.getSharedPreferences("pocket_profiles",Activity.MODE_PRIVATE);
            JSONArray existing=new JSONArray(prefs.getString("profiles","[]"));
            JSONArray merged=merge(existing,profiles);
            if(!prefs.edit().putString("profiles",merged.toString()).commit()){notice(a,"Import could not be saved.");return;}
            if(a instanceof PocketVpnActivity)((PocketVpnActivity)a).refresh();
            notice(a,profiles.length()+" VPN profile(s) imported. Enter credentials before connecting.");
        }catch(Exception e){notice(a,"Import failed. Existing profiles were not replaced.");}
    }
    private static void notice(Activity a,String text){Toast.makeText(a,text,Toast.LENGTH_LONG).show();}
}
