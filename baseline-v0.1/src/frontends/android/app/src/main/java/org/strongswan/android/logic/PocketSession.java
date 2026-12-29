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

package org.strongswan.android.logic;

import org.json.JSONObject;
import org.strongswan.android.data.VpnProfile;
import org.strongswan.android.data.VpnType;
import org.strongswan.android.utils.SettingsWriter;

public final class PocketSession {
    public static final String START = "com.ipsecpocket.client.START", STOP = "com.ipsecpocket.client.STOP";
    private static JSONObject pending, config;
    private static VpnProfile profile;
    public static volatile String state = "Disconnected", name = "";
    /** The gateway doesn't answer, or there is no network to reach it. */
    public static final String LOST = "Connection lost", RECONNECTING = "Reconnecting", OFFLINE = "No internet connection";
    private static volatile boolean offline;
    /** Time the current tunnel came up, as SystemClock.elapsedRealtime() */
    public static volatile long since;
    private static String nullable(JSONObject j,String k){String v=j.optString(k).trim();return v.isEmpty()?null:v;}
    public static synchronized void queue(JSONObject j){pending=j;offline=false;state="Connecting";name=j.optString("name");}
    /** The daemon is negotiating. That's a reconnect if the tunnel was already up. */
    static synchronized void connecting(){state=state.equals("Connected")||state.equals(LOST)||state.equals(RECONNECTING)?RECONNECTING:"Connecting";}
    /** Result of the heartbeat. Returns true if the state changed. */
    static synchronized boolean heartbeat(boolean alive){
        if(alive?offline||!state.equals(LOST):!state.equals("Connected"))return false;
        state=alive?"Connected":LOST;return true;
    }
    /** The phone gained or lost its last network. A regained network only counts once the gateway answers. Returns true if the state changed. */
    static synchronized boolean network(boolean available){
        if(offline!=available)return false;
        offline=!available;if(offline&&state.equals("Connected"))state=LOST;return true;
    }
    /** True while a tunnel is set up that can't carry traffic. */
    public static boolean interrupted(){String s=state;return s.equals(LOST)||s.equals(RECONNECTING);}
    /** The state as shown to the user. */
    public static String status(){return offline&&(interrupted()||state.equals("Connecting"))?OFFLINE:state;}
    public static synchronized VpnProfile consume(){
        JSONObject j=pending;pending=null;if(j==null){state="Credentials required";return null;}
        VpnProfile p=new VpnProfile();
        p.setName(j.optString("name"));p.setGateway(j.optString("gateway"));
        p.setVpnType(VpnType.IKEV2_EAP);p.setUsername(j.optString("username"));p.setPassword(j.optString("password"));
        p.setLocalId(nullable(j,"local_id"));p.setRemoteId(nullable(j,"remote_id"));
        p.setIkeProposal(j.optString("ike_proposal"));p.setEspProposal(j.optString("esp_proposal"));
        p.setPort(j.optInt("port",500));p.setMTU(j.optInt("mtu",1400));p.setNATKeepAlive(j.optInt("nat_keepalive",20));
        p.setUserCertificateAlias(nullable(j,"alias"));p.setDnsServers(nullable(j,"dns"));p.setIncludedSubnets(nullable(j,"routes"));
        p.setSplitTunneling(VpnProfile.SPLIT_TUNNELING_BLOCK_IPV6 | (j.optString("routes").isEmpty() ? VpnProfile.SPLIT_TUNNELING_BLOCK_IPV4 : 0));
        profile=p;config=j;return p;
    }
    public static synchronized boolean owns(VpnProfile p){return p!=null&&p==profile;}
    public static synchronized boolean writeSettings(SettingsWriter w,VpnProfile p){
        if(!owns(p)||config==null){state="Credentials required";return false;}
        JSONObject j=config;config=null;
        for(String k:new String[]{"type","psk"})w.setValue("connection."+k,j.optString(k));
        for(String k:new String[]{"ike_version","ike_lifetime","esp_lifetime","dpd","dpd_timeout"})w.setValue("connection."+k,j.optInt(k));
        for(String k:new String[]{"aggressive","mobike","force_encap","fragmentation","ipv6"})w.setValue("connection."+k,j.optBoolean(k));
        j.remove("psk");j.remove("password");return true;
    }
    public static synchronized void stop(){pending=null;config=null;if(profile!=null)profile.setPassword(null);profile=null;offline=false;state="Disconnected";name="";}
}
