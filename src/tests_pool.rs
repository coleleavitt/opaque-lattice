use crate::{attacks, pool};

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    let key = pool::ServerKey::generate();
    let (mut client, mut server, pair_wire) = pool::pair(&key);
    let mut all = true;
    let mut online = 0;
    let mut pre_wire = 0;
    for round in 0..6u8 {
        let x = [round; 9];
        let (cpre, spre, w) = pool::preprocess();
        pre_wire = w;
        let (st, req) = pool::request(&mut client, cpre, b"tag", &x);
        let req = pool::Request::from_bytes(&req.to_bytes()).unwrap();
        let resp = pool::blind_eval(&key, &mut server, spre, &req).unwrap();
        let resp_bytes = resp.to_bytes();
        online = req.to_bytes().len() + resp_bytes.len();
        let resp = pool::Response::from_bytes(&resp_bytes).unwrap();
        all &= pool::finalize(st, &resp) == pool::eval(&key, b"tag", &x);
    }
    check("pool oblivious evaluation equals the PRF, over encoded messages", all);
    println!("     pool wire bytes: pairing {} (once), preprocessing {} per evaluation, online {}", pair_wire, pre_wire, online);

    let (cpre, spre, _) = pool::preprocess();
    let (_, req) = pool::request(&mut client, cpre, b"tag", b"x");
    let (_, spre2, _) = pool::preprocess();
    let ok_first = pool::blind_eval(&key, &mut server, spre, &req).is_some();
    check("pool refuses a replayed counter", ok_first && pool::blind_eval(&key, &mut server, spre2, &req).is_none());

    let other = pool::ServerKey::generate();
    check("pool outputs depend on the key", pool::eval(&key, b"t", b"x") != pool::eval(&other, b"t", b"x"));
    check("pool outputs depend on the tag", pool::eval(&key, b"t1", b"x") != pool::eval(&key, b"t2", b"x"));

    // Attack: four malicious queries give the whole key, after which every
    // password guess can be evaluated offline.
    let key2 = pool::ServerKey::generate();
    let (mut c2, mut s2, _) = pool::pair(&key2);
    let (stolen, queries) = attacks::pool_key_extraction(&mut c2, &key2, &mut s2);
    check("attack: malicious Pool client extracts the key in 4 queries", queries == 4 && stolen.sk == key2.sk);
    check("attack: the stolen key evaluates any password offline", pool::eval(&stolen, b"user", b"hunter2") == pool::eval(&key2, b"user", b"hunter2"));
}
