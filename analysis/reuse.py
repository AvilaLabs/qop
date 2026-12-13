import json, subprocess, sys, collections
def cli(*a): return subprocess.run(["bitcoin-cli",*a],capture_output=True,text=True,check=True).stdout
def vs(n): return 1 if n<253 else 3 if n<=0xffff else 5
tip=int(cli("getblockcount")); N=int(sys.argv[1]); start=tip-N+1
tot=collections.Counter(); bytype=collections.Counter(); savetype=collections.Counter(); grp=collections.Counter()
for h in range(start,tip+1):
    b=json.loads(cli("getblock",cli("getblockhash",str(h)).strip(),"3"))
    tot["weight"]+=b["weight"]
    for tx in b["tx"][1:]:
        tot["tx"]+=1
        seen=collections.Counter()
        for vin in tx["vin"]:
            p=vin.get("prevout"); 
            if not p: continue
            spk=p["scriptPubKey"]["hex"]; t=p["scriptPubKey"]["type"]
            ss=len(bytes.fromhex(vin["scriptSig"]["hex"])); wit=[bytes.fromhex(x) for x in vin.get("txinwitness",[])]
            wb=(vs(len(wit))+sum(vs(len(x))+len(x) for x in wit)) if wit else 0
            ivb=(4*(36+4+vs(ss)+ss)+wb)/4
            tot["inputs"]+=1; tot["input_vb"]+=ivb
            if seen[spk]:
                tot["eligible"]+=1; bytype[t]+=1; savetype[t]+=max(0,ivb-41.75); tot["save_vb"]+=max(0,ivb-41.75)
            seen[spk]+=1
        k=max(seen.values()) if seen else 0
        if k>1: tot["tx_with_followers"]+=1; grp[min(k,50)]+=1
print(json.dumps({"blocks":[start,tip],"totals":tot,"eligible_by_type":bytype,"save_vb_by_type":{k:round(v) for k,v in savetype.items()},"largest_group_hist":sorted(grp.items())},indent=1))
print("eligible share of inputs %.3f; saved vB / total block vB %.4f; tx with followers %d of %d"%(tot["eligible"]/tot["inputs"], tot["save_vb"]/(tot["weight"]/4), tot["tx_with_followers"], tot["tx"]))
