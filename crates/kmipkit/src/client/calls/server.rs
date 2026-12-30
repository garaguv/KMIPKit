//! Calls about the server itself: what it supports, how it behaves, sessions
//! and asynchronous requests.

use super::{Call, for_both_clients};
use crate::Secret;
use crate::client::Client;
use crate::protocol::attributes::UsageLimits;
use crate::protocol::credential::Ticket;
use crate::protocol::operations::{
    AsynchronousCorrelationValues, CancelRequest, Constraints, DefaultsInformation,
    DelegatedLoginRequest, DiscoverVersionsRequest, GetConstraintsRequest, InteropRequest,
    LeaseTime, LogRequest, LoginRequest, LogoutRequest, ObjectGroups, Operations, PingRequest,
    Pkcs11Request, PollRequest, ProcessRequest, ProtocolVersion, QueryAsynchronousRequestsRequest,
    QueryRequest, Rights, SetConstraintsRequest, SetDefaultsRequest, SetEndpointRoleRequest,
};
use crate::spec::{EndpointRole, Enumeration, InteropFunction, Pkcs11Function, QueryFunction};

for_both_clients! {
    /// *Discover Versions*: asks which KMIP versions the server supports,
    /// its preferred one first.
    pub fn discover_versions(&mut self) -> Call<'_, DiscoverVersionsRequest, Self> {
        Call::new(self, DiscoverVersionsRequest::default())
    }

    /// *Query*: asks what the server supports and who it is; each function
    /// fills its part of the response.
    pub fn query(
        &mut self,
        functions: impl IntoIterator<Item = QueryFunction>,
    ) -> Call<'_, QueryRequest, Self> {
        Call::new(self, QueryRequest {
            query_functions: functions.into_iter().map(Into::into).collect(),
            object_groups: None,
        })
    }

    /// *Ping*: checks that the server answers. KMIP 2.1 and 3.0.
    pub fn ping(&mut self) -> Call<'_, PingRequest, Self> {
        Call::new(self, PingRequest::default())
    }

    /// *Log*: asks the server to write a message in its log.
    pub fn log(&mut self, message: impl Into<String>) -> Call<'_, LogRequest, Self> {
        Call::new(self, LogRequest {
            log_message: message.into(),
        })
    }

    /// *Login*: asks for a ticket to authenticate later requests with.
    pub fn login(&mut self) -> Call<'_, LoginRequest, Self> {
        Call::new(self, LoginRequest::default())
    }

    /// *Delegated Login*: asks for a ticket to give to someone else, which
    /// lets its holder do only what `rights` lists.
    pub fn delegated_login(&mut self, rights: Rights) -> Call<'_, DelegatedLoginRequest, Self> {
        Call::new(self, DelegatedLoginRequest {
            rights,
            ..DelegatedLoginRequest::default()
        })
    }

    /// *Logout*: ends the life of a ticket.
    pub fn logout(&mut self, ticket: Ticket) -> Call<'_, LogoutRequest, Self> {
        Call::new(self, LogoutRequest { ticket })
    }

    /// *Set Defaults*: replaces the attributes the server gives to new
    /// objects when the client does not; with `None`, the server returns to
    /// its own. KMIP 2.1 and 3.0.
    pub fn set_defaults(
        &mut self,
        defaults: Option<DefaultsInformation>,
    ) -> Call<'_, SetDefaultsRequest, Self> {
        Call::new(self, SetDefaultsRequest {
            defaults_information: defaults,
        })
    }

    /// *Set Constraints*: replaces the constraints the server applies to the
    /// attributes of objects; with `None`, it applies none. KMIP 2.1 and
    /// 3.0.
    pub fn set_constraints(
        &mut self,
        constraints: Option<Constraints>,
    ) -> Call<'_, SetConstraintsRequest, Self> {
        Call::new(self, SetConstraintsRequest { constraints })
    }

    /// *Get Constraints*: asks which constraints the server applies to the
    /// attributes of objects. KMIP 2.1 and 3.0.
    pub fn get_constraints(&mut self) -> Call<'_, GetConstraintsRequest, Self> {
        Call::new(self, GetConstraintsRequest::default())
    }

    /// *Set Endpoint Role*: asks to exchange the roles of client and server
    /// on this connection, so that the server can send requests.
    pub fn set_endpoint_role(&mut self, role: EndpointRole) -> Call<'_, SetEndpointRoleRequest, Self> {
        Call::new(self, SetEndpointRoleRequest {
            endpoint_role: role.into(),
        })
    }

    /// *PKCS#11*: calls a function of the PKCS#11 API on the server.
    /// `function` is its place in the list of functions of PKCS#11 3.0,
    /// from 1 (or a vendor-specific code).
    pub fn pkcs11(&mut self, function: u32) -> Call<'_, Pkcs11Request, Self> {
        Call::new(self, Pkcs11Request {
            interface: None,
            function,
            correlation_value: None,
            input_parameters: None,
        })
    }

    /// *PKCS#11* with a typed standard [`Pkcs11Function`] enumeration value.
    pub fn pkcs11_function(&mut self, function: Pkcs11Function) -> Call<'_, Pkcs11Request, Self> {
        self.pkcs11(function.value())
    }

    /// *Interop*: tells the server where the interoperability test case
    /// `identifier` begins and ends.
    pub fn interop(
        &mut self,
        function: InteropFunction,
        identifier: impl Into<String>,
    ) -> Call<'_, InteropRequest, Self> {
        Call::new(self, InteropRequest {
            interop_function: function.into(),
            interop_identifier: identifier.into(),
        })
    }

    /// *Poll*: asks for the result of a request the server is performing
    /// asynchronously ([`Error::Pending`](crate::Error::Pending) gave its
    /// correlation value). The response is that of the operation polled:
    /// read it with `PollResponse::payload`.
    pub fn poll(&mut self, correlation_value: impl Into<Vec<u8>>) -> Call<'_, PollRequest, Self> {
        Call::new(self, PollRequest {
            asynchronous_correlation_value: correlation_value.into(),
        })
    }

    /// *Cancel*: asks the server to stop performing an asynchronous request.
    pub fn cancel(&mut self, correlation_value: impl Into<Vec<u8>>) -> Call<'_, CancelRequest, Self> {
        Call::new(self, CancelRequest {
            asynchronous_correlation_value: correlation_value.into(),
        })
    }

    /// *Process*: asks the server to start performing an asynchronous
    /// request without waiting for its result. KMIP 2.1 and 3.0.
    pub fn process(&mut self, correlation_value: impl Into<Vec<u8>>) -> Call<'_, ProcessRequest, Self> {
        Call::new(self, ProcessRequest {
            asynchronous_correlation_value: correlation_value.into(),
        })
    }

    /// *Query Asynchronous Requests*: asks which requests the server is
    /// performing asynchronously and how far each one is. KMIP 2.1 and 3.0.
    pub fn query_asynchronous_requests(&mut self) -> Call<'_, QueryAsynchronousRequestsRequest, Self> {
        Call::new(self, QueryAsynchronousRequestsRequest::default())
    }
}

/// Declares the methods that limit the ticket a login asks for.
macro_rules! calls_for_tickets {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Asks for a ticket that lasts this long.
                pub fn lease_time(mut self, lease_time: LeaseTime) -> Self {
                    self.request.lease_time = Some(lease_time);
                    self
                }

                /// Asks for a ticket good for this many requests.
                pub fn request_count(mut self, count: i32) -> Self {
                    self.request.request_count = Some(count);
                    self
                }

                /// Sets *Usage Limits* on the ticket.
                pub fn usage_limits(mut self, limits: UsageLimits) -> Self {
                    self.request.usage_limits = Some(limits);
                    self
                }
            }
        )*
    };
}

calls_for_tickets!(LoginRequest, DelegatedLoginRequest);

impl<C> Call<'_, DiscoverVersionsRequest, C> {
    /// Appends one *Protocol Version* in preference order.
    pub fn protocol_version(mut self, version: impl Into<ProtocolVersion>) -> Self {
        self.request.protocol_versions.push(version.into());
        self
    }

    /// Appends multiple *Protocol Version*s in preference order.
    pub fn protocol_versions<V: Into<ProtocolVersion>>(
        mut self,
        versions: impl IntoIterator<Item = V>,
    ) -> Self {
        self.request
            .protocol_versions
            .extend(versions.into_iter().map(Into::into));
        self
    }
}

impl<C> Call<'_, QueryRequest, C> {
    /// Restricts the query answer to members of `groups` (KMIP 2.1 C-to-S only).
    pub fn object_groups(mut self, groups: ObjectGroups) -> Self {
        self.request.object_groups = Some(groups);
        self
    }
}

impl<C> Call<'_, QueryAsynchronousRequestsRequest, C> {
    /// Filters by specific *Asynchronous Correlation Values*.
    pub fn asynchronous_correlation_values(
        mut self,
        values: AsynchronousCorrelationValues,
    ) -> Self {
        self.request.asynchronous_correlation_values = Some(values);
        self
    }

    /// Filters by specific *Operations*.
    pub fn operations(mut self, operations: Operations) -> Self {
        self.request.operations = Some(operations);
        self
    }
}

impl<C> Call<'_, Pkcs11Request, C> {
    /// Selects the PKCS#11 interface name (e.g. `"PKCS 11"`).
    pub fn interface(mut self, interface: impl Into<String>) -> Self {
        self.request.interface = Some(interface.into());
        self
    }

    /// Gives the input parameters of the function, encoded as the PKCS#11
    /// profile says.
    pub fn input(mut self, parameters: impl Into<Secret<Vec<u8>>>) -> Self {
        self.request.input_parameters = Some(parameters.into());
        self
    }

    /// Continues the PKCS#11 session whose first response had this
    /// *Correlation Value*.
    pub fn correlation_value(mut self, correlation_value: impl Into<Vec<u8>>) -> Self {
        self.request.correlation_value = Some(correlation_value.into());
        self
    }
}
