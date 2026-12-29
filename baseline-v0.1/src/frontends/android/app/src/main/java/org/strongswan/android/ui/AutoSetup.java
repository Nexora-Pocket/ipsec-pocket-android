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
import android.view.*;
import android.widget.*;
import org.json.*;
import java.util.*;
import java.net.*;
import java.io.*;
import java.nio.*;
import java.math.BigInteger;
import java.security.SecureRandom;

public final class AutoSetup {
    public static final String AUTO="auto";
    private static final String DEFAULT="aes256-sha256-modp2048";
    private static final int[] DH={20,19,14,15,16,21};
    private static final String[] GROUP={"ecp384","ecp256","modp2048","modp3072","modp4096","ecp521"};
    private static final SecureRandom RNG=new SecureRandom();
    private AutoSetup(){}
    private static String text(View v){return v instanceof TextView?((TextView)v).getText().toString():"";}
    private static int indexLabel(LinearLayout root,String prefix){
        for(int i=0;i<root.getChildCount();i++)if(!(root.getChildAt(i) instanceof EditText)&&text(root.getChildAt(i)).startsWith(prefix))return i;
        return -1;
    }
    private static EditText after(LinearLayout root,int i){
        if(i<0)return null;
        for(int n=i+1;n<root.getChildCount();n++){View v=root.getChildAt(n);if(v instanceof EditText)return (EditText)v;}
        return null;
    }
    public static AlertDialog.Builder prepare(AlertDialog.Builder builder,View view){
        if(!(view instanceof ScrollView))return builder.setView(view);
        View inner=((ScrollView)view).getChildAt(0);
        if(!(inner instanceof LinearLayout))return builder.setView(view);
        LinearLayout root=(LinearLayout)inner;
        int first=indexLabel(root,"Phase 1"),second=indexLabel(root,"Phase 2");
        int local=indexLabel(root,"Local IKE ID"),net=indexLabel(root,"Network & advanced"),legacy=indexLabel(root,"IKEv1 Aggressive");
        int auth=indexLabel(root,"IKE version and authentication");
        EditText ike=after(root,first),esp=after(root,second),name=after(root,indexLabel(root,"Profile name"));
        if(first<0||second<0||local<0||net<0||auth<0||ike==null||esp==null||name==null)return builder.setView(view);
        Context c=root.getContext();
        ArrayList<View> advanced=new ArrayList<>(),proposals=new ArrayList<>();
        for(int i=local;i<root.getChildCount();i++)advanced.add(root.getChildAt(i));
        for(int i=first;i<net;i++)proposals.add(root.getChildAt(i));
        if(legacy>=0)advanced.add(root.getChildAt(legacy));
        ((TextView)root.getChildAt(auth)).setText("Authentication / preferred IKE version");
        boolean selected=AUTO.equals(ike.getText().toString())&&AUTO.equals(esp.getText().toString());
        boolean fresh=name.getText().toString().trim().isEmpty();
        final String[] manual={selected?DEFAULT:ike.getText().toString(),selected?DEFAULT:esp.getText().toString()};
        Switch auto=new Switch(c);auto.setText("Auto detect VPN settings");auto.setChecked(selected||fresh);
        TextView hint=new TextView(c);hint.setText("Detect IKE version and negotiate modern encryption, DH and PFS. Choose your authentication method below.");
        hint.setTextSize(13);hint.setPadding(0,4,0,12);
        root.addView(auto,auth);root.addView(hint,auth+1);
        Button expand=new Button(c);expand.setAllCaps(false);expand.setText("Show advanced settings");
        root.addView(expand,root.indexOfChild(advanced.get(0)));
        final boolean[] expanded={false};
        Runnable refresh=()->{
            boolean on=auto.isChecked();
            for(View v:advanced)v.setVisibility(expanded[0]&&(!on||!proposals.contains(v))?View.VISIBLE:View.GONE);
            expand.setText(expanded[0]?"Hide advanced settings":"Show advanced settings");
            hint.setText(on?"Detect IKE version and negotiate encryption, DH and PFS. Authentication must still match the gateway.":"Manual configuration • Open advanced settings to edit Phase 1 and Phase 2.");
        };
        if(auto.isChecked()){ike.setText(AUTO);esp.setText(AUTO);}
        auto.setOnCheckedChangeListener((b,on)->{
            if(on){manual[0]=ike.getText().toString();manual[1]=esp.getText().toString();ike.setText(AUTO);esp.setText(AUTO);}
            else {ike.setText(AUTO.equals(manual[0])?DEFAULT:manual[0]);esp.setText(AUTO.equals(manual[1])?DEFAULT:manual[1]);expanded[0]=true;ProposalFix.rebind(ike);ProposalFix.rebind(esp);}
            refresh.run();
        });
        expand.setOnClickListener(v->{expanded[0]=!expanded[0];refresh.run();});
        refresh.run();return builder.setView(view);
    }
    // Explicit modern proposal alternatives; IKEv1 needs one transform per kind.
    public static String ikeProposals(int version){
        List<String> out=new ArrayList<>();
        if(version==2){String groups="-"+dashGroups();return "aes256gcm16-aes128gcm16-prfsha384-prfsha256"+groups+",aes256-aes128-sha256-sha384"+groups;}
        for(String group:GROUP){
            out.add("aes256-sha256-"+group);
            out.add("aes256-sha384-"+group);
            out.add("aes128-sha256-"+group);
        }
        return join(out);
    }
    public static String espProposals(int version){
        List<String> out=new ArrayList<>();
        if(version==2){String groups="-"+dashGroups();return "aes256gcm16-aes128gcm16"+groups+",aes256-aes128-sha256-sha384"+groups+",aes256gcm16-aes128gcm16,aes256-aes128-sha256-sha384";}
        for(String group:GROUP){
            out.add("aes256-sha256-"+group);
            out.add("aes256-sha384-"+group);
            out.add("aes128-sha256-"+group);
        }
        out.add("aes256-sha256");out.add("aes256-sha384");out.add("aes128-sha256");
        return join(out);
    }
    private static String dashGroups(){StringBuilder b=new StringBuilder();for(String g:GROUP){if(b.length()!=0)b.append('-');b.append(g);}return b.toString();}
    private static String join(List<String> x){StringBuilder b=new StringBuilder();for(String s:x){if(b.length()!=0)b.append(',');b.append(s);}return b.toString();}
    public static String mapType(String t,int version){
        if(version==2){
            switch(t){case "ikev1-psk":return "ikev2-psk";case "ikev1-xauth-psk":return "ikev2-psk-eap";case "ikev1-cert":return "ikev2-cert";case "ikev1-xauth-cert":return "ikev2-cert-eap";default:return t.startsWith("ikev2-")?t:null;}
        }else{
            switch(t){case "ikev2-psk":return "ikev1-psk";case "ikev2-psk-eap":return "ikev1-xauth-psk";case "ikev2-cert":return "ikev1-cert";case "ikev2-cert-eap":return "ikev1-xauth-cert";default:return t.startsWith("ikev1-")?t:null;}
        }
    }
    private static void finish(PocketVpnActivity a,JSONObject j,int version){
        try{
            String type=mapType(j.optString("type"),version);
            if(type==null)throw new IllegalArgumentException("The detected IKE version needs a different authentication method. Edit your profile.");
            JSONObject run=new JSONObject(j.toString());
            run.put("type",type);run.put("ike_version",version);run.put("ike_proposal",ikeProposals(version));run.put("esp_proposal",espProposals(version));
            if(version==2)run.put("aggressive",false);
            a.request(run);
        }catch(Exception e){Toast.makeText(a,"Unable to prepare automatic VPN settings. Edit your profile and try manual mode.",Toast.LENGTH_LONG).show();}
    }
    static boolean begin(PocketVpnActivity a,JSONObject j){
        if(!AUTO.equals(j.optString("ike_proposal"))||!AUTO.equals(j.optString("esp_proposal")))return false;
        if(a.isFinishing())return true;
        final boolean[] canceled={false};
        ProgressDialog progress=new ProgressDialog(a);progress.setMessage("Detecting VPN gateway…");progress.setCancelable(true);
        progress.setOnCancelListener(d->canceled[0]=true);progress.show();
        new Thread(()->{
            int version=0;
            try{
                InetAddress address=InetAddress.getByName(j.optString("gateway"));
                int port=j.optInt("port",500);
                if(probe(address,port,2,j.optString("type")))version=2;
                else if(mapType(j.optString("type"),1)!=null&&probe(address,port,1,j.optString("type")))version=1;
            }catch(Exception ignored){}
            final int detected=version;
            a.runOnUiThread(()->{
                if(canceled[0]||a.isFinishing()||a.isDestroyed())return;
                progress.dismiss();
                if(detected==2){finish(a,j,2);return;}
                if(detected==1){
                    new AlertDialog.Builder(a).setTitle("IKEv1 detected")
                    .setMessage("The gateway responded to an IKEv1 probe. IKE version detection is not authenticated; confirm the legacy protocol before connecting.")
                    .setNegativeButton("Cancel",null).setPositiveButton("Use IKEv1",(d,w)->finish(a,j,1)).show();return;
                }
                int preferred=j.optInt("ike_version",2);
                new AlertDialog.Builder(a).setTitle("Gateway detection inconclusive")
                    .setMessage("No supported IKE response was received. The gateway may block probes, be unreachable, or require a specific mode. Try your selected IKE version with automatic crypto proposals, or edit the profile.")
                    .setNegativeButton("Cancel",null).setPositiveButton("Try IKEv"+preferred,(d,w)->finish(a,j,preferred)).show();
            });
        },"pocket-ike-detect").start();
        return true;
    }
    private static byte[] random(int size){byte[] b=new byte[size];RNG.nextBytes(b);return b;}
    private static void put16(ByteArrayOutputStream b,int n){b.write(n>>>8);b.write(n);}
    private static void put32(ByteArrayOutputStream b,int n){b.write(n>>>24);b.write(n>>>16);b.write(n>>>8);b.write(n);}
    private static void bytes(ByteArrayOutputStream b,byte[] a){b.write(a,0,a.length);}
    private static byte[] payload(int next,byte[] body){ByteArrayOutputStream b=new ByteArrayOutputStream();b.write(next);b.write(0);put16(b,body.length+4);bytes(b,body);return b.toByteArray();}
    private static byte[] transform(boolean more,int type,int id,int key){ByteArrayOutputStream b=new ByteArrayOutputStream();b.write(more?3:0);b.write(0);put16(b,key==0?8:12);b.write(type);b.write(0);put16(b,id);if(key!=0){put16(b,0x800e);put16(b,key);}return b.toByteArray();}
    private static byte[] v2(byte[] spi){
        ByteArrayOutputStream t=new ByteArrayOutputStream();
        bytes(t,transform(true,1,12,256));bytes(t,transform(true,2,5,0));bytes(t,transform(true,3,12,0));
        bytes(t,transform(true,4,14,0));bytes(t,transform(true,4,19,0));bytes(t,transform(false,4,20,0));
        ByteArrayOutputStream proposal=new ByteArrayOutputStream();proposal.write(0);proposal.write(0);put16(proposal,8+t.size());proposal.write(1);proposal.write(1);proposal.write(0);proposal.write(6);bytes(proposal,t.toByteArray());
        // RFC 3526 group 14 prime; generate a real ephemeral public key.
        BigInteger p=new BigInteger("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",16);
        byte[] y=BigInteger.valueOf(2).modPow(new BigInteger(256,RNG).setBit(255),p).toByteArray();byte[] key=new byte[256];System.arraycopy(y,Math.max(0,y.length-256),key,Math.max(0,256-y.length),Math.min(256,y.length));
        ByteArrayOutputStream k=new ByteArrayOutputStream();put16(k,14);put16(k,0);bytes(k,key);
        ByteArrayOutputStream body=new ByteArrayOutputStream();bytes(body,payload(34,proposal.toByteArray()));bytes(body,payload(40,k.toByteArray()));bytes(body,payload(0,random(32)));
        return header(spi,33,0x20,34,8,body.toByteArray());
    }
    private static void tv(ByteArrayOutputStream b,int type,int value){put16(b,0x8000|type);put16(b,value);}
    private static byte[] v1(byte[] spi,String type){
        int auth=type.contains("xauth")||type.contains("eap")?(type.contains("cert")?65005:65001):(type.contains("cert")?3:1);
        ByteArrayOutputStream tr=new ByteArrayOutputStream();int n=0;
        for(int group:new int[]{14,19,20}){
            ByteArrayOutputStream attrs=new ByteArrayOutputStream();tv(attrs,1,7);tv(attrs,2,4);tv(attrs,3,auth);tv(attrs,4,group);tv(attrs,14,256);tv(attrs,11,1);tv(attrs,12,28800);
            tr.write(++n==3?0:3);tr.write(0);put16(tr,8+attrs.size());tr.write(n);tr.write(1);put16(tr,0);bytes(tr,attrs.toByteArray());
        }
        ByteArrayOutputStream pr=new ByteArrayOutputStream();pr.write(0);pr.write(0);put16(pr,8+tr.size());pr.write(1);pr.write(1);pr.write(0);pr.write(3);bytes(pr,tr.toByteArray());
        ByteArrayOutputStream sa=new ByteArrayOutputStream();put32(sa,1);put32(sa,1);bytes(sa,pr.toByteArray());
        return header(spi,1,0x10,2,0,payload(0,sa.toByteArray()));
    }
    private static byte[] header(byte[] spi,int next,int version,int exchange,int flags,byte[] body){
        ByteArrayOutputStream b=new ByteArrayOutputStream();bytes(b,spi);bytes(b,new byte[8]);b.write(next);b.write(version);b.write(exchange);b.write(flags);put32(b,0);put32(b,28+body.length);bytes(b,body);return b.toByteArray();
    }
    public static boolean validResponse(byte[] b,int n,byte[] spi,int version,int offset){
        if(n<offset+28)return false;
        if(offset==4&&(b[0]!=0||b[1]!=0||b[2]!=0||b[3]!=0))return false;
        for(int i=0;i<8;i++)if(b[offset+i]!=spi[i])return false;
        if(((b[offset+17]&255)>>4)!=version)return false;
        int ex=b[offset+18]&255,flags=b[offset+19]&255;
        if(version==2&&(ex!=34||(flags&32)==0))return false;
        if(version==1&&ex!=2&&ex!=5)return false;
        int len=ByteBuffer.wrap(b,offset+24,4).getInt();
        if(len<32||len>n-offset||ByteBuffer.wrap(b,offset+20,4).getInt()!=0)return false;
        int plen=((b[offset+30]&255)<<8)|(b[offset+31]&255);if(plen<4||plen>len-28)return false;
        int next=b[offset+16]&255;
        if(version==2&&next!=33&&next!=41)return false;
        if(version==1&&next!=1&&next!=11)return false;
        return true;
    }
    private static boolean probe(InetAddress address,int port,int version,String type)throws Exception{
        byte[] spi=random(8),packet=version==2?v2(spi):v1(spi,type);
        int offset=port==4500?4:0;
        if(offset==4){byte[] x=new byte[packet.length+4];System.arraycopy(packet,0,x,4,packet.length);packet=x;}
        try(DatagramSocket s=new DatagramSocket()){
            s.connect(address,port);s.setSoTimeout(2200);s.send(new DatagramPacket(packet,packet.length));
            byte[] data=new byte[4096];DatagramPacket r=new DatagramPacket(data,data.length);
            s.receive(r);return validResponse(data,r.getLength(),spi,version,offset);
        } catch(SocketTimeoutException|PortUnreachableException e){return false;}
    }
}
