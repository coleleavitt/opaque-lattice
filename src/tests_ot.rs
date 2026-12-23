use crate::{mlkem, ot, rng};

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    let n = 40;
    let mut choices = Vec::new();
    let mut msgs = Vec::new();
    for i in 0..n {
        choices.push(rng::below(2) == 1);
        let len = 1 + i % 33;
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        rng::fill(&mut a);
        rng::fill(&mut b);
        msgs.push([a, b]);
    }
    let setup = ot::Setup::new();
    let (state, req) = ot::receiver_request(&setup, &choices);
    let resp = ot::sender_respond(&setup, &req, &msgs).unwrap();
    let got = ot::receiver_finish(state, &resp).unwrap();
    let mut ok = true;
    for i in 0..n {
        ok &= got[i] == msgs[i][choices[i] as usize];
    }
    check("ot receiver gets the chosen messages", ok);

    // The receiver holds a secret key for the chosen side only. Decapsulating
    // the other side with that key must not give the other message.
    let mut c1 = vec![false; 4];
    c1[2] = true;
    let m1: Vec<[Vec<u8>; 2]> = (0..4).map(|i| [vec![i as u8; 16], vec![100 + i as u8; 16]]).collect();
    let (st, rq) = ot::receiver_request(&setup, &c1);
    let rs = ot::sender_respond(&setup, &rq, &m1).unwrap();
    let mut flipped = ot::Response { cts: Vec::new(), pads: Vec::new() };
    for i in 0..4 {
        flipped.cts.push([rs.cts[i][1], rs.cts[i][0]]);
        flipped.pads.push([rs.pads[i][1].clone(), rs.pads[i][0].clone()]);
    }
    let wrong = ot::receiver_finish(st, &flipped).unwrap();
    let mut none_leak = true;
    for i in 0..4 {
        none_leak &= wrong[i] != m1[i][0] && wrong[i] != m1[i][1];
    }
    check("ot other message stays hidden", none_leak);

    // A request under another matrix seed, or with an invalid key, is refused.
    let other = ot::Setup::new();
    let (_, rq2) = ot::receiver_request(&other, &c1);
    check("ot refuses a foreign rho", ot::sender_respond(&setup, &rq2, &m1).is_none());
    let (_, mut rq3) = ot::receiver_request(&setup, &c1);
    rq3.keys[1][0][0] = 0xff;
    rq3.keys[1][0][1] = 0xff;
    check("ot refuses an invalid key", ot::sender_respond(&setup, &rq3, &m1).is_none() && !mlkem::ek_is_valid(&rq3.keys[1][0]));
    check("ot refuses a wrong count", ot::sender_respond(&setup, &req, &m1).is_none());

    // 1-of-16.
    let table_msgs: Vec<Vec<u8>> = (0..16).map(|i| vec![i as u8 * 3; 5]).collect();
    let mut all = true;
    for x in [0usize, 5, 15] {
        let (keys, table) = ot::n_sender_prepare(&table_msgs);
        let chosen = ot::run_local(&ot::n_choices(x, 4), &keys);
        all &= ot::n_receiver_open(x, &chosen, &table) == table_msgs[x];
        let y = (x + 1) % 16;
        all &= ot::n_receiver_open(y, &chosen, &table) != table_msgs[y];
    }
    check("ot 1-of-16 opens only the chosen entry", all);
}
