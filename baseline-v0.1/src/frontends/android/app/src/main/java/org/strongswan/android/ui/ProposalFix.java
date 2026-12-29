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
import android.widget.EditText;
import android.widget.Spinner;
import java.util.ArrayList;
import java.util.Arrays;
public final class ProposalFix {
    private ProposalFix() {}
    private static final class Binding {
        final String[] enc, hash, dh;
        final Spinner e,h,d;
        final boolean esp;
        final String original;
        final int ei,hi,di;
        Binding(String[] enc,Spinner e,String[] hash,Spinner h,String[] dh,Spinner d,boolean esp,EditText target) {
            this.enc=enc;this.e=e;this.hash=hash;this.h=h;this.dh=dh;this.d=d;this.esp=esp;
            original=target.getText().toString().trim();
            String first=original.split(",",-1)[0];
            ei=initial(first,enc,0,false);hi=initial(first,hash,0,true);di=initial(first,dh,esp?dh.length-1:0,false);
            e.setSelection(ei);h.setSelection(hi);d.setSelection(di);
        }
    }
    public static int initial(String first,String[] options,int fallback,boolean prf) {
        for(String token:first.split("-")) for(int i=0;i<options.length;i++)
            if(token.equals(options[i]) || (prf&&token.equals("prf"+options[i]))) return i;
        return fallback;
    }
    public static String replaceDh(String original,String[] groups,String selected) {
        String[] proposals=original.split(",",-1);
        ArrayList<String> tokens=new ArrayList<>();
        boolean inserted=false;
        for(String t:proposals[0].split("-")) {
            if(Arrays.asList(groups).contains(t)) {
                if(!inserted&&!selected.equals("none")){tokens.add(selected);inserted=true;}
            } else tokens.add(t);
        }
        if(!inserted&&!selected.equals("none"))tokens.add(selected);
        proposals[0]=join(tokens.toArray(new String[0]),"-");
        return join(proposals,",");
    }
    private static String join(String[] a,String delimiter) {
        StringBuilder b=new StringBuilder();
        for(int i=0;i<a.length;i++){if(i!=0)b.append(delimiter);b.append(a[i]);}return b.toString();
    }
    public static void bind(String[] enc,Spinner e,String[] hash,Spinner h,String[] dh,Spinner d,boolean esp,EditText target) {
        target.setTag(new Binding(enc,e,hash,h,dh,d,esp,target));
    }
    /** Re-read the text after it was replaced in code, so later dropdown changes still apply. */
    public static void rebind(EditText target) {
        Object tag=target.getTag();
        if(!(tag instanceof Binding))return;
        Binding b=(Binding)tag;
        bind(b.enc,b.e,b.hash,b.h,b.dh,b.d,b.esp,target);
    }
    public static String value(EditText target) {
        String current=target.getText().toString().trim();
        Object tag=target.getTag();
        if(!(tag instanceof Binding))return current;
        Binding b=(Binding)tag;
        // Manual text / explicit Use or Add proposal wins over pending dropdown changes.
        if(!current.equals(b.original))return current;
        int ei=b.e.getSelectedItemPosition(),hi=b.h.getSelectedItemPosition(),di=b.d.getSelectedItemPosition();
        if(ei<0||hi<0||di<0|| (ei==b.ei&&hi==b.hi&&di==b.di))return current;
        String group=b.dh[di];
        if(!b.esp&&group.equals("none"))throw new IllegalArgumentException("Phase 1 requires a DH group.");
        if(ei==b.ei&&hi==b.hi)return replaceDh(current,b.dh,group);
        String cipher=b.enc[ei],hash=b.hash[hi];
        boolean aead=cipher.contains("gcm")||cipher.contains("poly1305");
        String first=cipher+(aead?(b.esp?"":"-prf"+hash):"-"+hash)+(group.equals("none")?"":"-"+group);
        int comma=current.indexOf(',');
        return first+(comma<0?"":current.substring(comma));
    }
}
