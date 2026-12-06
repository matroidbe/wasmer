use std::{
    io,
    sync::{Arc, Weak},
};

use mio::Token;

use crate::{
    InterestHandler, InterestType, InterestWakerMap, MultiplexedInterestHandler, Selector,
};

#[derive(Debug)]
#[must_use = "Leaking token guards will break the IO subsystem"]
pub struct InterestGuard {
    selector: Weak<Selector>,
    pub(crate) token: Token,
}
impl Drop for InterestGuard {
    fn drop(&mut self) {
        self.drop_internal();
    }
}
impl InterestGuard {
    pub fn new(
        selector: &Arc<Selector>,
        handler: Box<dyn InterestHandler + Send + Sync>,
        source: &mut dyn mio::event::Source,
        interest: mio::Interest,
    ) -> io::Result<InterestGuard> {
        let token = selector.add(handler, source, interest)?;
        Ok(Self {
            selector: Arc::downgrade(selector),
            token,
        })
    }

    pub fn unregister(&mut self, source: &mut dyn mio::event::Source) -> io::Result<()> {
        if let Some(selector) = self.selector.upgrade() {
            selector.remove(self.token, Some(source))?;
        }
        Ok(())
    }

    pub fn replace_handler(
        &mut self,
        handler: Box<dyn InterestHandler + Send + Sync>,
    ) -> Result<(), Box<dyn InterestHandler + Send + Sync>> {
        match self.selector.upgrade() {
            Some(selector) => {
                selector.replace(self.token, handler);
                Ok(())
            }
            _ => Err(handler),
        }
    }

    pub fn interest(&mut self, interest: InterestType) {
        if let Some(selector) = self.selector.upgrade() {
            selector.push_interest(self.token, interest);
        }
    }

    pub fn attach_waker_map(&mut self, waker_map: InterestWakerMap) {
        if let Some(selector) = self.selector.upgrade() {
            selector.attach_waker_map(self.token, waker_map);
        }
    }

    fn drop_internal(&mut self) {
        if let Some(selector) = self.selector.upgrade() {
            selector.remove(self.token, None).ok();
        }
    }
}

#[derive(Debug)]
pub enum HandlerGuardState {
    None,
    ExternalHandler(InterestGuard),
    WakerMap(InterestGuard, InterestWakerMap),
    ExternalHandlerWithWakerMap(InterestGuard, InterestWakerMap),
}

impl HandlerGuardState {
    pub fn set_external_handler(
        &mut self,
        selector: &Arc<Selector>,
        source: &mut dyn mio::event::Source,
        interest: mio::Interest,
        handler: Box<dyn InterestHandler + Send + Sync>,
    ) -> io::Result<()> {
        let mut current = HandlerGuardState::None;
        std::mem::swap(self, &mut current);

        match current {
            HandlerGuardState::None => {
                *self = HandlerGuardState::ExternalHandler(InterestGuard::new(
                    selector, handler, source, interest,
                )?);
                Ok(())
            }
            HandlerGuardState::ExternalHandler(mut guard) => match guard.replace_handler(handler) {
                Ok(()) => {
                    *self = HandlerGuardState::ExternalHandler(guard);
                    Ok(())
                }
                Err(handler) => {
                    guard.unregister(source).ok();
                    *self = HandlerGuardState::ExternalHandler(InterestGuard::new(
                        selector, handler, source, interest,
                    )?);
                    Ok(())
                }
            },
            HandlerGuardState::WakerMap(mut guard, waker_map)
            | HandlerGuardState::ExternalHandlerWithWakerMap(mut guard, waker_map) => {
                let handler = MultiplexedInterestHandler::new(handler, waker_map.clone());
                match guard.replace_handler(handler) {
                    Ok(()) => {
                        *self = HandlerGuardState::ExternalHandlerWithWakerMap(guard, waker_map);
                        Ok(())
                    }
                    Err(handler) => {
                        guard.unregister(source).ok();
                        *self = HandlerGuardState::ExternalHandlerWithWakerMap(
                            InterestGuard::new(selector, handler, source, interest)?,
                            waker_map,
                        );
                        Ok(())
                    }
                }
            }
        }
    }

    pub fn remove_external_handler(
        &mut self,
        source: &mut dyn mio::event::Source,
    ) -> io::Result<()> {
        let mut current = HandlerGuardState::None;
        std::mem::swap(self, &mut current);
        match current {
            HandlerGuardState::None => Ok(()),
            HandlerGuardState::ExternalHandler(mut guard) => guard.unregister(source),
            HandlerGuardState::WakerMap(guard, waker_map) => {
                *self = HandlerGuardState::WakerMap(guard, waker_map);
                Ok(())
            }
            HandlerGuardState::ExternalHandlerWithWakerMap(mut guard, waker_map) => {
                let res = guard.replace_handler(Box::new(waker_map.clone()));
                match res {
                    Ok(()) => {
                        *self = HandlerGuardState::WakerMap(guard, waker_map);
                        Ok(())
                    }
                    Err(_) => {
                        guard.unregister(source).ok();
                        Ok(())
                    }
                }
            }
        }
    }

    pub fn remove_all_handlers(&mut self, source: &mut dyn mio::event::Source) -> io::Result<()> {
        let mut current = HandlerGuardState::None;
        std::mem::swap(self, &mut current);
        match current {
            HandlerGuardState::None => Ok(()),
            HandlerGuardState::ExternalHandler(mut guard)
            | HandlerGuardState::WakerMap(mut guard, _)
            | HandlerGuardState::ExternalHandlerWithWakerMap(mut guard, _) => {
                guard.unregister(source)
            }
        }
    }

    pub fn push_interest(&mut self, interest: InterestType) {
        match self {
            HandlerGuardState::ExternalHandler(guard)
            | HandlerGuardState::ExternalHandlerWithWakerMap(guard, _) => {
                guard.interest(interest);
            }
            HandlerGuardState::WakerMap(_, waker_map) => {
                waker_map.push_interest(interest);
            }
            HandlerGuardState::None => {}
        }
    }

    pub fn pop_waker_interest(&mut self, interest: InterestType) -> bool {
        match self {
            HandlerGuardState::WakerMap(_, waker_map)
            | HandlerGuardState::ExternalHandlerWithWakerMap(_, waker_map) => {
                waker_map.pop(interest)
            }
            HandlerGuardState::ExternalHandler(_) | HandlerGuardState::None => false,
        }
    }
}

pub fn state_as_waker_map<'a>(
    state: &'a mut HandlerGuardState,
    selector: &'_ Arc<Selector>,
    source: &'_ mut dyn mio::event::Source,
) -> io::Result<&'a mut InterestWakerMap> {
    match state {
        HandlerGuardState::None => {
            let waker_map = InterestWakerMap::default();
            *state = HandlerGuardState::WakerMap(
                InterestGuard::new(
                    selector,
                    Box::new(waker_map.clone()),
                    source,
                    mio::Interest::READABLE | mio::Interest::WRITABLE,
                )?,
                waker_map,
            );
        }
        HandlerGuardState::ExternalHandler(guard) => {
            let waker_map = InterestWakerMap::default();
            guard.attach_waker_map(waker_map.clone());

            let mut current = HandlerGuardState::None;
            std::mem::swap(state, &mut current);
            if let HandlerGuardState::ExternalHandler(guard) = current {
                *state = HandlerGuardState::ExternalHandlerWithWakerMap(guard, waker_map);
            }
        }
        HandlerGuardState::WakerMap(_, _)
        | HandlerGuardState::ExternalHandlerWithWakerMap(_, _) => {}
    }
    Ok(match state {
        HandlerGuardState::WakerMap(_, map)
        | HandlerGuardState::ExternalHandlerWithWakerMap(_, map) => map,
        _ => unreachable!(),
    })
}
