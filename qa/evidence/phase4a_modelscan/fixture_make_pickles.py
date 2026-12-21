import pickle, os
# Malicious: __reduce__ triggers os.system on unpickle (classic modelscan CRITICAL)
class Evil:
    def __reduce__(self):
        return (os.system, ("echo AIRECON_BENIGN_MARKER",))
with open("/tmp/p4_loot/malicious_model.pkl", "wb") as f:
    pickle.dump(Evil(), f)
# Clean: plain data, no reduce/global callables
with open("/tmp/p4_loot/clean_model.pkl", "wb") as f:
    pickle.dump({"weights":[1,2,3],"layers":["dense","relu"]}, f)
print("wrote:", os.listdir("/tmp/p4_loot"))
