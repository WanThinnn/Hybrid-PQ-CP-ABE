// SPDX-License-Identifier: Apache-2.0
//! Bounded per-thread LRU. Only public keys are retained; no secret-key cache.
use crate::{decode, valid_public, Result, KEY};
use rabe::schemes::ac17::Ac17PublicKey;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

const CAPACITY: usize = 4;
thread_local! {
    static CACHE: RefCell<VecDeque<(Vec<u8>, Rc<Ac17PublicKey>)>> = const { RefCell::new(VecDeque::new()) };
}
pub unsafe fn get(data: *const u8, len: usize) -> Result<Rc<Ac17PublicKey>> {
    crate::limits::budget(len, crate::limits::MAX_PUBLIC_JSON)?;
    let json = crate::bytes(data, len)?;
    if let Some(key) = CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let index = cache.iter().position(|(input, _)| input == json)?;
        let entry = cache.remove(index)?;
        let key = Rc::clone(&entry.1);
        cache.push_front(entry);
        Some(key)
    }) {
        return Ok(key);
    }
    let key: Ac17PublicKey = decode(data, len)?;
    if !valid_public(&key) {
        return Err((KEY, "invalid AC17 public-key shape"));
    }
    let key = Rc::new(key);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() == CAPACITY {
            cache.pop_back();
        }
        cache.push_front((json.to_vec(), Rc::clone(&key)));
    });
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reuses_keys_and_bounds_entries_without_sharing_threads() {
        CACHE.with(|cache| cache.borrow_mut().clear());
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/ac17-legacy.json"))
                .unwrap();
        let mut json = serde_json::to_vec(&fixture["public_key"]).unwrap();
        unsafe {
            let key = get(json.as_ptr(), json.len()).unwrap();
            assert!(Rc::ptr_eq(&key, &get(json.as_ptr(), json.len()).unwrap()));
            for _ in 0..CAPACITY + 1 {
                json.push(b' ');
                get(json.as_ptr(), json.len()).unwrap();
            }
            CACHE.with(|cache| assert_eq!(cache.borrow().len(), CAPACITY));
        }
        #[cfg(not(target_family = "wasm"))]
        std::thread::spawn(|| CACHE.with(|cache| assert!(cache.borrow().is_empty())))
            .join()
            .unwrap();
    }
}
