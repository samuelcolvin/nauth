#![no_main]
//! The one fuzz target. Every input goes through the checks on the parsing functions
//! (`nauth_fuzz::functions`). An input that starts with `>` is also sent, without the `>`, to a running nauth
//! (`nauth_fuzz::world`): what follows the first `@UP@` is what the upstream answers with, a status line and
//! header lines. The parts of such an input go through the function checks too, which run thousands of times
//! faster than a request does. An input that starts with `!` is a list of operations on users and credentials
//! (`nauth_fuzz::races`). One that starts with `~` is sent to a nauth that passes WebSockets on, and one that starts
//! with `2` is sent over HTTP/2.

use libfuzzer_sys::fuzz_target;
use nauth_fuzz::{functions, races, world};

const UPSTREAM: &[u8] = b"@UP@";

fuzz_target!(|data: &[u8]| {
    if let Some(steps) = data.strip_prefix(b"!") {
        functions::check(steps);
        return races::check(steps);
    }
    let (how, data) = match data.split_first() {
        Some((how @ (b'>' | b'~' | b'2'), data)) => (*how, data),
        _ => return functions::check(data),
    };
    let at = data.windows(UPSTREAM.len()).position(|w| w == UPSTREAM);
    let (request, reply) = at.map_or((data, &[][..]), |i| (&data[..i], &data[i + UPSTREAM.len()..]));
    functions::check(data);
    functions::headers(request, reply);
    // the request target: between the first two spaces
    let target = request.split(|b| *b == b' ').nth(1).and_then(|t| std::str::from_utf8(t).ok());
    if let Some(target) = target {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        functions::path(path.strip_prefix('/').unwrap_or(path));
        functions::query(query);
    }
    match how {
        b'2' => world::check_h2(request, reply),
        _ => world::check(request, reply, how == b'~'),
    }
});
