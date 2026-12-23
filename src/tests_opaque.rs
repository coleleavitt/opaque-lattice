use crate::ksf::KsfParams;
use crate::opaque::{self, Identities};
use crate::{attacks, gc_oprf, rng};

const KSF: KsfParams = KsfParams::insecure_for_testing();

fn register(setup: &opaque::ServerSetup, id: &[u8], pw: &[u8], ids: Identities) -> (opaque::RegistrationRecord, [u8; 64]) {
    let (st, req) = opaque::registration_start(pw);
    let resp = opaque::registration_respond(setup, &req, id).unwrap();
    opaque::registration_finish(st, &resp, ids, KSF).unwrap()
}

fn login(setup: &opaque::ServerSetup, rec: &opaque::RegistrationRecord, id: &[u8], pw: &[u8], ids: Identities, ksf: KsfParams) -> Option<([u8; 64], [u8; 64], [u8; 64])> {
    let (st, ke1) = opaque::login_start(pw);
    let (sst, ke2) = opaque::login_respond(setup, rec, id, &ke1, ids)?;
    let (ke3, res) = opaque::login_finish(st, &ke2, ids, ksf)?;
    let server_key = opaque::login_finish_server(sst, &ke3)?;
    Some((res.session_key, server_key, res.export_key))
}

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    // OPRF.
    let key: gc_oprf::Key = rng::bytes();
    let (st, req) = gc_oprf::blind(b"hunter2");
    let resp = gc_oprf::evaluate(&key, &req).unwrap();
    println!("     gc-oprf wire bytes: request {}, response {}", req.wire_len(), resp.wire_len());
    check("gc-oprf oblivious evaluation equals the PRF", gc_oprf::finalize(st, &resp) == Some(gc_oprf::eval(&key, b"hunter2")));
    let seed: [u8; 64] = rng::bytes();
    check("gc-oprf keys differ per credential", gc_oprf::derive_key(&seed, b"alice") != gc_oprf::derive_key(&seed, b"bob"));
    let (_, mut short) = gc_oprf::blind(b"x");
    short.ot.keys.pop();
    check("gc-oprf refuses a short request", gc_oprf::evaluate(&key, &short).is_none());

    // Registration and login.
    let setup = opaque::ServerSetup::generate();
    let (rec, export_reg) = register(&setup, b"alice", b"correct horse", Identities::default());
    let ok = login(&setup, &rec, b"alice", b"correct horse", Identities::default(), KSF);
    check("opaque login agrees on a session key", matches!(ok, Some((c, s, _)) if c == s));
    check("opaque export key matches registration", matches!(ok, Some((_, _, e)) if e == export_reg));
    let again = login(&setup, &rec, b"alice", b"correct horse", Identities::default(), KSF);
    check("opaque session keys are fresh per login", matches!((ok, again), (Some((a, _, _)), Some((b, _, _))) if a != b));
    check("opaque wrong password fails", login(&setup, &rec, b"alice", b"correct horse!", Identities::default(), KSF).is_none());
    check("opaque wrong credential id fails", login(&setup, &rec, b"bob", b"correct horse", Identities::default(), KSF).is_none());
    check("opaque KSF mismatch fails", login(&setup, &rec, b"alice", b"correct horse", Identities::default(), KsfParams { m_cost: 128, t_cost: 1, p_cost: 1 }).is_none());
    let other = opaque::ServerSetup::generate();
    check("opaque another server's keys fail", login(&other, &rec, b"alice", b"correct horse", Identities::default(), KSF).is_none());

    let ids = Identities { server: Some(b"login.example.com"), client: Some(b"alice@example.com") };
    let (rec2, _) = register(&setup, b"alice2", b"pw", ids);
    check("opaque explicit identities work", login(&setup, &rec2, b"alice2", b"pw", ids, KSF).is_some());
    check("opaque identity mismatch fails", login(&setup, &rec2, b"alice2", b"pw", Identities { server: Some(b"evil.example.com"), ..ids }, KSF).is_none());

    // Tampering with KE2 makes the client refuse; tampering with KE3 makes the server refuse.
    let mut refused = true;
    for field in 0..5 {
        let (st, ke1) = opaque::login_start(b"correct horse");
        let (_, mut ke2) = opaque::login_respond(&setup, &rec, b"alice", &ke1, Identities::default()).unwrap();
        match field {
            0 => ke2.signature[10] ^= 1,
            1 => ke2.server_mac[0] ^= 1,
            2 => ke2.ct_static[5] ^= 1,
            3 => ke2.ct_ephemeral[5] ^= 1,
            _ => ke2.masked_response[100] ^= 1,
        }
        refused &= opaque::login_finish(st, &ke2, Identities::default(), KSF).is_none();
    }
    check("opaque client refuses a tampered KE2", refused);
    let (st, ke1) = opaque::login_start(b"correct horse");
    let (sst, ke2) = opaque::login_respond(&setup, &rec, b"alice", &ke1, Identities::default()).unwrap();
    let (mut ke3, _) = opaque::login_finish(st, &ke2, Identities::default(), KSF).unwrap();
    println!("     login wire bytes: KE1 {}, KE2 {}, KE3 64", ke1.wire_len(), ke2.wire_len());
    ke3.client_mac[0] ^= 1;
    check("opaque server refuses a tampered KE3", opaque::login_finish_server(sst, &ke3).is_none());

    // A KE3 from one session does not finish another.
    let (st_a, ke1_a) = opaque::login_start(b"correct horse");
    let (_, ke2_a) = opaque::login_respond(&setup, &rec, b"alice", &ke1_a, Identities::default()).unwrap();
    let (ke3_a, _) = opaque::login_finish(st_a, &ke2_a, Identities::default(), KSF).unwrap();
    let (_, ke1_b) = opaque::login_start(b"correct horse");
    let (sst_b, _) = opaque::login_respond(&setup, &rec, b"alice", &ke1_b, Identities::default()).unwrap();
    check("opaque server refuses a replayed KE3", opaque::login_finish_server(sst_b, &ke3_a).is_none());

    check("attack: the original crate's login bypass now fails", !attacks::original_login_bypass(&setup, &rec, b"alice"));

    // One login with the production Argon2id profile, timed end to end.
    let ksf = KsfParams::owasp_baseline();
    let (st, req) = opaque::registration_start(b"pw");
    let resp = opaque::registration_respond(&setup, &req, b"timed").unwrap();
    let (rec3, _) = opaque::registration_finish(st, &resp, Identities::default(), ksf).unwrap();
    let start = std::time::Instant::now();
    let done = login(&setup, &rec3, b"timed", b"pw", Identities::default(), ksf).is_some();
    println!("     login with owasp_baseline KSF: {} ms (client + server, one thread)", start.elapsed().as_millis());
    check("opaque login with the owasp_baseline KSF", done);
}
