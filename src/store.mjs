export function sqliteAdapter(db, registry) {
  db.exec(`
    PRAGMA busy_timeout=2000;
    CREATE TABLE IF NOT EXISTS oauth_state (
      model TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
      expires INTEGER, grant_id TEXT, uid TEXT, user_code TEXT, PRIMARY KEY(model,id)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS oauth_expires ON oauth_state(expires);
    CREATE INDEX IF NOT EXISTS oauth_grant ON oauth_state(grant_id);
    CREATE INDEX IF NOT EXISTS oauth_uid ON oauth_state(model,uid);
    CREATE INDEX IF NOT EXISTS oauth_user_code ON oauth_state(model,user_code);
  `);
  const get=db.prepare('SELECT payload FROM oauth_state WHERE model=? AND id=? AND (expires IS NULL OR expires>?)');
  const uid=db.prepare('SELECT payload FROM oauth_state WHERE model=? AND uid=? AND (expires IS NULL OR expires>?)');
  const code=db.prepare('SELECT payload FROM oauth_state WHERE model=? AND user_code=? AND (expires IS NULL OR expires>?)');
  const set=db.prepare('INSERT INTO oauth_state VALUES(?,?,?,?,?,?,?) ON CONFLICT(model,id) DO UPDATE SET payload=excluded.payload,expires=excluded.expires,grant_id=excluded.grant_id,uid=excluded.uid,user_code=excluded.user_code');
  const remove=db.prepare('DELETE FROM oauth_state WHERE model=? AND id=?');
  const consume=db.prepare("UPDATE oauth_state SET payload=json_set(payload,'$.consumed',?) WHERE model=? AND id=?");
  const revoke=db.prepare('DELETE FROM oauth_state WHERE model=? AND grant_id=?');
  const prune=db.prepare('DELETE FROM oauth_state WHERE expires<=?');
  let lastPrune=0;
  const now=()=>Math.floor(Date.now()/1000);
  const unpack=(row)=>row?JSON.parse(row.payload):undefined;
  return class {
    constructor(model){this.model=model;}
    async upsert(id,p,ttl){
      const t=now();
      if(t-lastPrune>600){prune.run(t);lastPrune=t;}
      set.run(this.model,id,JSON.stringify(p),typeof ttl==='number'?t+ttl:null,p.grantId??null,p.uid??null,p.userCode??null);
    }
    async find(id){
      if(this.model==='Client')return registry?.find(id)?.metadata;
      return unpack(get.get(this.model,id,now()));
    }
    async findByUid(v){return unpack(uid.get(this.model,v,now()));}
    async findByUserCode(v){return unpack(code.get(this.model,v,now()));}
    async destroy(id){remove.run(this.model,id);}
    async consume(id){consume.run(now(),this.model,id);}
    async revokeByGrantId(id){revoke.run(this.model,id);}
  };
}
