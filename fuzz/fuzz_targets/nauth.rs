#![no_main]
//! The one fuzz target. Every input goes through the checks on the parsing functions
//! (`nauth_fuzz::functions`). An input that starts with `>` is also sent, without the `>`, to a running nauth
//! (`nauth_fuzz::world`): what follows the first `@UP@` is what the upstream answers with, a status line and
//! header lines. The parts of such an input go through the function checks too, which run thousands of times
//! faster than a request does.

use libfuzzer_sys::fuzz_target;
use nauth_fuzz::{functions, world};

const UPSTREAM: &[u8] = b"@UP@";

fuzz_target!(|data: &[u8]| {
    let Some(data) = data.strip_prefix(b">") else { return functions::check(data) };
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
    world::check(request, reply);
});
