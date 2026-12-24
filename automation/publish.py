#!/usr/bin/env python3
"""Trusted release job: takes prebuilt ULPK packages staged by the developer.
Only runs on a request commit to the owner's main branch."""
from __future__ import annotations
import base64, binascii, gzip, hashlib, json, os, re, struct, subprocess, tempfile, xml.etree.ElementTree as ET
from pathlib import Path

REPO = "wengelcatano/urialegacyreleases"
MAX_PACKAGE = 512 * 1024 * 1024
INITIAL_CATALOG_SHA = "ced9d45ab97c28afcef178f35e10a869ddaeefc79a0f0a62f07434478d9e1a62"
INITIAL_SIGNATURE_SHA = "1a0be8b0e71de88acc4cbe5a3cc3976aab1a67decd9b6f89e3786c3a67cb1221"
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
TAG = re.compile(r"catalog-[0-9]{6}\Z")
PART = re.compile(r"[A-Za-z0-9_. -]{1,110}\Z")

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data): return hashlib.sha256(data).hexdigest()
def version(v): return tuple(int(x) for x in v.split("."))
def valid_part(s):
    return bool(PART.fullmatch(s)) and s not in (".","..") and not s.endswith((".", " ")) and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])", s.split(".")[0])

def valid_bundle(s): return valid_part(s) and len(s)>5 and s.lower().endswith(".vst3")
def valid_path(s): return len(s)<=240 and all(valid_part(x) for x in s.split("/"))

def parse_ulpk(data):
    need(12 <= len(data) <= MAX_PACKAGE and data[:8] == b"ULPK100\0", "Bad ULPK header")
    pos = 8
    def read(n):
        nonlocal pos
        need(0 <= n <= len(data)-pos, "Truncated ULPK")
        val=data[pos:pos+n];pos+=n;return val
    def num(fmt): return struct.unpack(fmt, read(struct.calcsize(fmt)))[0]
    def string(limit):
        n=num("<I");need(n<=limit,"ULPK string too long");s=read(n).decode("utf-8")
        need("\x00" not in s,"NUL in ULPK metadata");return s
    product,title,ver,kind,description,bundle=(string(x) for x in (64,128,32,16,500,110))
    need(ID.fullmatch(product) and VERSION.fullmatch(ver) and valid_bundle(bundle) and kind in ("Instrument","Effect"),"Invalid ULPK identity")
    need(title and all(ord(x)>=32 and ord(x)!=127 for x in title+description),"Invalid metadata")
    count=num("<I");need(0<count<=8192,"Invalid ULPK file count")
    files=set();dirs=set();dll=False
    for _ in range(count):
        name=string(240);need(valid_path(name),"Unsafe ULPK path")
        name=name.lower();need(name not in files and name not in dirs,"Duplicate ULPK path")
        parents=name.split("/")[:-1];prefix=""
        for part in parents:
            prefix=prefix+"/"+part if prefix else part
            need(prefix not in files,"File/directory collision");dirs.add(prefix)
        files.add(name)
        length=num("<Q");crc=num("<I");payload=read(length)
        need(binascii.crc32(payload)&0xffffffff==crc,"ULPK CRC mismatch")
        if name==("Contents/x86_64-win/"+bundle).lower():
            need(len(payload)>=128 and payload[:2]==b"MZ","Invalid VST3 DLL")
            pe=struct.unpack_from("<I",payload,60)[0]
            need(pe+26<=len(payload) and payload[pe:pe+6]==b"PE\x00\x00\x64\x86" and payload[pe+24:pe+26]==b"\x0b\x02","Not a Windows x64 VST3 DLL")
            dll=True
    need(dll and pos==len(data),"Missing VST3 DLL or trailing content")
    return {"id":product,"version":ver,"bundle":bundle,"size":len(data),"sha256":sha(data)}

def validate_catalog(c):
    need(c.get("schema")==1 and c.get("repository")==REPO,"Wrong catalog identity")
    seq=c.get("sequence");tag=c.get("tag")
    need(type(seq) is int and 1<=seq<=999999 and tag==f"catalog-{seq:06d}","Invalid catalog sequence")
    products=c.get("products");need(isinstance(products,list) and 1<=len(products)<=128,"Invalid catalog size")
    ids=set();bundles=set()
    for p in products:
        i=p.get("id","");v=p.get("version","");b=p.get("bundle","");t=p.get("tag","");a=p.get("asset","");h=p.get("sha256","")
        need(ID.fullmatch(i) and VERSION.fullmatch(v) and valid_bundle(b) and TAG.fullmatch(t) and int(t[8:])<=seq and int(t[8:])>0 and a==f"{i}-{v}.ulpk" and HEX.fullmatch(h) and type(p.get("size")) is int and 12<=p["size"]<=MAX_PACKAGE,"Invalid catalog entry")
        need(i not in ids and b.lower() not in bundles,"Duplicate product or bundle")
        ids.add(i);bundles.add(b.lower())
    return c

def der(tag, content):
    n=len(content)
    length=bytes([n]) if n<128 else bytes([128+(n.bit_length()+7)//8])+n.to_bytes((n.bit_length()+7)//8,"big")
    return bytes([tag])+length+content

def der_int(data):
    raw=data.lstrip(b"\0") or b"\0"
    if raw[0]&128: raw=b"\0"+raw
    return der(2,raw)

def rsa_xml_to_pem(xml):
    root=ET.fromstring(xml)
    need(root.tag=="RSAKeyValue","Bad signing key format")
    fields=[base64.b64decode(root.findtext(k),validate=True) for k in ("Modulus","Exponent","D","P","Q","DP","DQ","InverseQ")]
    need(len(fields[0])==384,"Expected 3072-bit RSA signing key")
    blob=der(48,der_int(b"\0")+b"".join(der_int(x) for x in fields))
    return b"-----BEGIN RSA PRIVATE KEY-----\n"+base64.encodebytes(blob)+b"-----END RSA PRIVATE KEY-----\n"

def shell(*args, text=False, capture=False):
    return subprocess.run(list(map(str,args)),check=True,text=text,stdout=subprocess.PIPE if capture else None,
                          stderr=None).stdout

def gh_json(path): return json.loads(shell("gh","api",path,text=True,capture=True))
def download_release(tag,target):
    need(TAG.fullmatch(tag),"Unsafe old release tag")
    target.mkdir()
    shell("gh","release","download",tag,"--repo",REPO,"--dir",target,"--pattern","catalog.json","--pattern","catalog.sig")
    return (target/"catalog.json").read_bytes(),(target/"catalog.sig").read_bytes()

def verify_catalog(raw,sig,public,root):
    catalog_file=root/"verify.json";signature_file=root/"verify.sig"
    catalog_file.write_bytes(raw);signature_file.write_bytes(sig)
    shell("openssl","dgst","-sha256","-verify",public,"-signature",signature_file,catalog_file)
    return validate_catalog(json.loads(raw))

def request_package(entry,root,tag):
    name=entry["path"]
    need(re.fullmatch(r"staged/[a-z0-9][a-z0-9-]{0,63}-[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\.ulpk\.gz",name),"Unsafe staged file")
    need(type(entry["size"]) is int and 12<=entry["size"]<=MAX_PACKAGE and HEX.fullmatch(entry["sha256"]),"Invalid staged size/hash")
    # Read no more than the signed request's advertised length plus one.
    with gzip.open(root/name,"rb") as f: data=f.read(entry["size"]+1)
    need(len(data)==entry["size"] and sha(data)==entry["sha256"],"Staged package SHA-256 mismatch")
    meta=parse_ulpk(data)
    meta["tag"]=tag;meta["asset"]=f'{meta["id"]}-{meta["version"]}.ulpk'
    need(name=="staged/"+meta["asset"]+".gz","Staged package filename does not match internal version")
    return meta,data

def build_catalog(old,request,root,output):
    need(request["schema"]==1 and request["repository"]==REPO,"Wrong publication request")
    need(old["sequence"]==request["base_sequence"],"Unexpected catalog sequence; new explicit request needed")
    tag=f'catalog-{old["sequence"]+1:06d}'
    need(TAG.fullmatch(tag),"Sequence exhausted")
    products={p["id"]:dict(p) for p in old["products"]}
    entries=request["packages"]
    need(isinstance(entries,list) and 1<=len(entries)<=128,"Invalid publication request package list")
    updated=set();assets=[]
    for entry in entries:
        meta,data=request_package(entry,root,tag)
        i=meta["id"];need(i not in updated,"Duplicate request product")
        if i in products:
            previous=products[i]
            need(meta["bundle"]==previous["bundle"] and version(meta["version"])>version(previous["version"]),"Bundle rename or non-increasing version")
        need(not any(p["id"]!=i and p["bundle"].lower()==meta["bundle"].lower() for p in products.values()),"Bundle conflict")
        updated.add(i);products[i]=meta
        target=output/meta["asset"];target.write_bytes(data);assets.append(target)
        print(f"Validated {i} {meta['version']} ({meta['size']} bytes)")
    new=validate_catalog({"schema":1,"repository":REPO,"sequence":old["sequence"]+1,"tag":tag,"products":[products[k] for k in sorted(products)]})
    return new,assets

def main():
    root=Path(__file__).resolve().parent.parent
    request=json.loads((root/"publish/request.json").read_text())
    xml=os.environ.pop("URIA_PUBLISHER_RSA_XML","")
    need(xml,"Cloud signing key missing. Complete the one-time setup first.")
    private_pem=rsa_xml_to_pem(xml);del xml
    with tempfile.TemporaryDirectory(prefix="uria-publish-") as td:
        tmp=Path(td);key=tmp/"publisher.pem";key.touch(mode=0o600);key.write_bytes(private_pem);del private_pem
        public=tmp/"publisher.pub.pem"
        shell("openssl","pkey","-in",key,"-pubout","-out",public)
        latest=gh_json(f"repos/{REPO}/releases/latest")
        old_tag=latest["tag_name"]
        need(TAG.fullmatch(old_tag) and not latest["draft"] and not latest["prerelease"],"Unexpected latest release")
        raw,sig=download_release(old_tag,tmp/"old")
        # The single existing Windows-signed catalog is anchored to its
        # verified digests. Every subsequent catalog requires the cloud key.
        if old_tag=="catalog-000001":
            need(sha(raw)==INITIAL_CATALOG_SHA and sha(sig)==INITIAL_SIGNATURE_SHA,"The original trusted catalog changed")
            old=validate_catalog(json.loads(raw))
        else:
            old=verify_catalog(raw,sig,public,tmp)
        need(old["tag"]==old_tag,"Old catalog tag mismatch")
        for item in old["products"]:
            release=gh_json(f"repos/{REPO}/releases/tags/{item['tag']}")
            asset=next((a for a in release["assets"] if a["name"]==item["asset"]),None)
            need(asset and asset["size"]==item["size"] and asset.get("digest")=="sha256:"+item["sha256"],"A previously published asset changed or is missing")
        new,assets=build_catalog(old,request,root,tmp)
        tag=new["tag"];cat=tmp/"catalog.json";signature=tmp/"catalog.sig"
        cat.write_bytes(json.dumps(new,ensure_ascii=True,indent=2).encode()+b"\n")
        shell("openssl","dgst","-sha256","-sign",key,"-out",signature,cat)
        verify_catalog(cat.read_bytes(),signature.read_bytes(),public,tmp)
        # Resume a failed upload safely only if a matching draft exists; never
        # mutate an already published release, or silently overwrite a draft.
        releases=gh_json(f"repos/{REPO}/releases?per_page=100")
        need(not any(r["tag_name"]==tag for r in releases),"Target tag already has a release; inspect draft before retrying")
        shell("gh","release","create",tag,*assets,cat,signature,"--repo",REPO,"--title",f"Uria Legacy catalog {new['sequence']}","--notes", "Automated verified publication. "+", ".join(a.name for a in assets),"--draft","--target",os.environ["GITHUB_SHA"])
        shell("gh","release","edit",tag,"--repo",REPO,"--draft=false","--latest")
        print(f"Published https://github.com/{REPO}/releases/tag/{tag}")

if __name__=="__main__": main()
