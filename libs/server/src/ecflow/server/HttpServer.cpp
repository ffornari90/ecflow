// SPDX-FileCopyrightText: 2009- European Centre for Medium-Range Weather Forecasts (ECMWF)
// SPDX-License-Identifier: Apache-2.0

#include "ecflow/server/HttpServer.hpp"

#include <exception>
#include <optional>

#include "ecflow/base/ClientToServerRequest.hpp"
#include "ecflow/base/Identification.hpp"
#include "ecflow/base/ServerToClientResponse.hpp"
#include "ecflow/base/stc/PreAllocatedReply.hpp"
#include "ecflow/core/ErrorCode.hpp"
#include "ecflow/core/Log.hpp"
#include "ecflow/core/Version.hpp"
#include "ecflow/server/ListeningSocket.hpp"
#include "ecflow/server/ServerEnvironment.hpp"
#include "ecflow/service/auth/OidcVerifier.hpp"

inline void log_error(char const* where, boost::beast::error_code ec) {
    using namespace ecf;
    LOG(Log::ERR, where << ": " << ec.message());
}

// NOLINTBEGIN(bugprone-macro-parentheses)
#define LOG_LEVEL(LEVEL, WHERE, MESSAGE)                                      \
    {                                                                         \
        using namespace ecf;                                                  \
        std::cout << LEVEL << " (" << WHERE << "): " << MESSAGE << std::endl; \
    }
// NOLINTEND(bugprone-macro-parentheses)

#define LOG_ERROR(WHERE, MESSAGE) LOG_LEVEL("ERR", WHERE, MESSAGE)
#define LOG_DEBUG(WHERE, MESSAGE) LOG_LEVEL("DBG", WHERE, MESSAGE)

static const std::string CONTENT_TYPE = "application/json";

/// @brief Decodes an HTTP request and prepares the response or a safe error reply.
/// @tparam Body The request body type.
/// @tparam Allocator The request fields allocator.
/// @param[in] request The incoming HTTP request.
/// @param[out] response The response to send.
/// @param[out] is_terminate Whether the accepted command terminates the server.
/// @param[in] server The server executing the command.
template <class Body, class Allocator>
void handle_request(const boost::beast::http::request<Body, boost::beast::http::basic_fields<Allocator>>& request,
                    boost::beast::http::response<boost::beast::http::string_body>& response,
                    bool& is_terminate,
                    BaseServer* server,
                    const ecf::service::auth::OidcVerifier* oidc) {
    using response_t = boost::beast::http::response<boost::beast::http::string_body>;

    // Returns a bad request response

    auto const bad_request = [&request](boost::beast::string_view why) {
        response_t res{boost::beast::http::status::bad_request, request.version()};
        res.set(boost::beast::http::field::server, ecf::Version::full());
        res.set(boost::beast::http::field::content_type, "text/plain");
        res.keep_alive(request.keep_alive());
        res.body() = std::string(why);
        res.prepare_payload();
        return res;
    };

    // Returns a 401 Unauthorized response, used when in-server OIDC verification rejects a Bearer token

    auto const unauthorized = [&request](boost::beast::string_view why) {
        response_t res{boost::beast::http::status::unauthorized, request.version()};
        res.set(boost::beast::http::field::server, ecf::Version::full());
        res.set(boost::beast::http::field::content_type, "text/plain");
        res.set(boost::beast::http::field::www_authenticate, "Bearer");
        res.keep_alive(request.keep_alive());
        res.body() = std::string(why);
        res.prepare_payload();
        return res;
    };

    // Handle only POST requests
    if (request.method() != boost::beast::http::verb::post) {
        response = bad_request("Unknown HTTP-method");
        return;
    }

    ClientToServerRequest inbound_request;
    ServerToClientResponse outbound_response;

    // 1) Retrieve inbound_request from request body
    try {
        ecf::restore_from_string(request.body(), inbound_request);
    }
    catch (const std::exception&) {
        // Both the body and decoder text can contain credentials.
        LOG(ecf::Log::ERR, "HttpServer::handle_request: Unable to decode data (" << request.body().size() << " bytes)");
        response = bad_request("Invalid argument");
        return;
    }

    {
        ecf::Identity identity = ecf::Identity::make_none();

        // HTTP header names are case-insensitive (RFC 9110) and Beast keeps each name as it was received, so
        // the Authorization header is looked up regardless of its case.
        auto authorization = std::find_if(std::begin(request), std::end(request), [](auto& field) {
            return boost::beast::iequals(field.name_string(), "Authorization");
        });
        const bool has_authorization = authorization != std::end(request);

        // The identity may be carried by the X-Auth-Username / X-Auth-Password request headers (injected by
        // a reverse proxy) or by the inbound command.
        bool identity_headers = false;
        std::string username;
        std::string password;
        {
            auto found = std::find_if(std::begin(request), std::end(request), [](auto& field) {
                return field.name_string() == "X-Auth-Username";
            });
            if (found != std::end(request)) {
                identity_headers = true;
                username         = std::string{found->value()};
            }
        }
        {
            auto found = std::find_if(std::begin(request), std::end(request), [](auto& field) {
                return field.name_string() == "X-Auth-Password";
            });
            if (found != std::end(request)) {
                identity_headers = true;
                password         = std::string{found->value()};
            }
        }

        // An "Authorization: Bearer <token>" header is verified in-server (see below). Any other
        // Authorization scheme is left to the pre-existing behaviour.
        bool is_bearer = false;
        std::string bearer_token;
        if (has_authorization) {
            const std::string header    = std::string{authorization->value()};
            const auto scheme_separator = header.find(' ');
            // The auth-scheme token is case-insensitive (RFC 9110)
            if (scheme_separator != std::string::npos &&
                boost::beast::iequals(header.substr(0, scheme_separator), "Bearer")) {
                is_bearer    = true;
                bearer_token = header.substr(scheme_separator + 1);
            }
        }

        if (is_bearer) {
            // Verify the OIDC access token in-server and take the username from the VERIFIED claims.
            // Reject (401) when verification fails or when OIDC is not configured, and never fall
            // through to the (forgeable) X-Auth-* request headers.
            if (oidc == nullptr || !oidc->enabled()) {
                response = unauthorized("Bearer token presented but in-server OIDC verification is not configured");
                return;
            }
            const auto verified = oidc->verify(bearer_token);
            if (!verified) {
                response = unauthorized("Invalid, expired or untrusted OIDC token");
                return;
            }
            LOG_DEBUG("HttpServer::handle_request",
                      "Identity extracted from VERIFIED OIDC Bearer token (" << verified->username << ")");
            identity = ecf::Identity::make_secure_user(verified->username);
        }
        else if (has_authorization && identity_headers) {
            LOG_DEBUG("HttpServer::handle_request", "Identity extracted from HTTP(s) request header (Authorisation)");
            identity = ecf::Identity::make_secure_user(username);
        }
        else if (identity_headers) {
            LOG_DEBUG("HttpServer::handle_request",
                      "Identity extracted from HTTP(s) request header (X-Auth-Username)");
            identity = ecf::Identity::make_user(username, password);
        }
        else {
            LOG_DEBUG("HttpServer::handle_request", "Identity extracted from inbound Command");
            identity = ecf::identify(inbound_request.get_cmd());
        }

        LOG_DEBUG("HttpServer::handle_request", "Identity extracted is " << identity.as_string());

        inbound_request.get_cmd()->set_identity(std::move(identity));
    }

    // 2) Handle request, as per TcpBaseServer::handle_request()
    {
        // Tag termination request, to be handled by the caller
        is_terminate = inbound_request.terminateRequest();

        try {
            // Service the inbound request, handling the request will populate the outbound_response_
            // Note:: Handle request will first authenticate
            outbound_response.set_cmd(inbound_request.handleRequest(server));
        }
        catch (const ecf::CodedError& e) {
            outbound_response.set_cmd(PreAllocatedReply::error_cmd(e.what(), e.code()));
        }
        catch (std::exception& e) {
            outbound_response.set_cmd(PreAllocatedReply::error_cmd(e.what()));
        }

        // Only a request that succeeded terminates the server: not one refused by the authentication or the
        // authorisation, nor a group with a sub-command denied or failed
        is_terminate = is_terminate && outbound_response.get_cmd() && outbound_response.get_cmd()->ok();

        // Clean up after inbound_request_ has run. i.e like re-claiming memory
        inbound_request.cleanup();
    }

    // 3) Serialize outbound_response into response body
    std::string outbound;
    ecf::save_as_string(outbound, outbound_response);

    outbound_response.cleanup();

    // 4) Ship response
    boost::beast::http::string_body::value_type body = outbound;

    // Cache the size since we need it after the move
    auto const size = body.size();

    // Respond to POST request
    response = response_t{std::piecewise_construct,
                          std::make_tuple(std::move(body)),
                          std::make_tuple(boost::beast::http::status::ok, request.version())};
    response.set(boost::beast::http::field::server, BOOST_BEAST_VERSION_STRING);
    response.set(boost::beast::http::field::content_type, CONTENT_TYPE);
    response.content_length(size);
    response.keep_alive(request.keep_alive());
}

// Handles an HTTP server connection
class HttpSession : public std::enable_shared_from_this<HttpSession> {
    boost::asio::ip::tcp::socket socket_;
    // Buffers for incoming and outgoing data
    boost::beast::flat_buffer buffer_{};
    boost::beast::http::request<boost::beast::http::string_body> request_{};
    boost::beast::http::response<boost::beast::http::string_body> response_{};
    std::optional<boost::beast::http::request_parser<boost::beast::http::string_body>> parser_{};
    bool is_terminate_{false};
    // The Http server that owns this session
    HttpServer* owner_;

    friend class HttpServer;

public:
    // Take ownership of the stream
    HttpSession(boost::asio::ip::tcp::socket&& socket, HttpServer* owner)
        : socket_(std::move(socket)),
          owner_{owner} {}

    void run() {
        // Clear the incoming and outgoing data buffers used buy the session
        buffer_   = {};
        request_  = {};
        response_ = {};

        boost::asio::dispatch(socket_.get_executor(), [self = shared_from_this()]() { self->do_read(); });
    }

    void do_read() {
        // A request larger than the limit of the server is refused, unread; without a limit, the default
        // limit of the parser applies, as before
        parser_.emplace();
        if (const auto limit = owner_->server()->limits().request_size; limit > 0) {
            parser_->body_limit(limit);
        }
        boost::beast::http::async_read(
            socket_,
            buffer_,
            *parser_,
            [self = shared_from_this()](boost::beast::error_code ec, std::size_t bytes_transferred) {
                self->on_read(ec, bytes_transferred);
            });
    }

    void on_read(boost::beast::error_code ec, [[maybe_unused]] std::size_t bytes_transferred) {

        // Handle connection that has been closed
        if (ec == boost::beast::http::error::end_of_stream) {
            return do_close();
        }

        // A request larger than the limit is answered with an error, and the connection closed
        if (ec == boost::beast::http::error::body_limit) {
            log_error("HttpSession::on_read: the request exceeds the limit of the server "
                      "(/ecflow/server/limits/request_size)",
                      ec);
            response_ = {};
            response_.version(11);
            response_.result(boost::beast::http::status::payload_too_large);
            response_.set(boost::beast::http::field::content_type, "text/plain");
            response_.body() = "The request exceeds the limit of the server (/ecflow/server/limits/request_size)";
            response_.keep_alive(false);
            response_.prepare_payload();
            return send_response();
        }

        // Handle eventual read error
        if (ec) {
            return log_error("HttpSession::on_read", ec);
        }

        request_ = parser_->release();

        // A throw while servicing the request must never escape into the asio completion handler: that
        // would close the connection without any HTTP response, which a reverse proxy reports as a 502.
        auto const internal_error = [this](const char* what) {
            LOG(ecf::Log::ERR, "HttpSession::on_read: " << what);
            response_ = {};
            response_.version(request_.version());
            response_.result(boost::beast::http::status::internal_server_error);
            response_.set(boost::beast::http::field::server, ecf::Version::full());
            response_.set(boost::beast::http::field::content_type, "text/plain");
            response_.keep_alive(false);
            response_.body() = "Internal server error";
            response_.prepare_payload();
        };

        // Handle actual request
        try {
            handle_request(request_, response_, is_terminate_, owner_->server(), owner_->oidc_verifier());
        }
        catch (const std::exception& e) {
            internal_error(e.what());
        }
        catch (...) {
            internal_error("unknown exception");
        }

        // Send the response
        send_response();
    }

    void send_response() {
        // Write the response
        boost::beast::http::async_write(
            socket_,
            response_,
            [self = shared_from_this()](boost::beast::error_code ec, std::size_t bytes_transferred) {
                self->on_write(ec, bytes_transferred);
            });
    }

    void on_write(boost::beast::error_code ec, [[maybe_unused]] std::size_t bytes_transferred) {
        // Handle eventual write error
        if (ec) {
            return log_error("HttpSession::on_write", ec);
        }

        // Honour keep-alive: keep the connection open when the request and the response both allow it,
        // and close it otherwise. Closing unconditionally broke the persistent-connection pools of
        // reverse proxies placed in front of the server.
        if (!response_.keep_alive()) {
            return do_close();
        }

        // Reset for the next request on this connection
        response_ = {};
        request_  = {};
        do_read();
    }

    void do_close() {
        // Send a TCP shutdown
        boost::beast::error_code ec;
        socket_.shutdown(boost::asio::ip::tcp::socket::shutdown_send, ec);

        // At this point the connection is closed gracefully

        // Handle terminate request (in case the request was a termination request, the owning server must terminate)
        owner_->handle_terminate(is_terminate_);
    }
};

HttpServer::HttpServer(BaseServer* server, boost::asio::io_context& io, ServerEnvironment& env)
    : server_{server},
      io_{io},
      acceptor_{io} {
    // Configure in-server OIDC Bearer-token verification from the server environment; the verifier is only
    // enabled when both ECF_OIDC_ISSUER and ECF_OIDC_JWKS_URI are set.
    {
        ecf::service::auth::OidcVerifier::Config config;
        config.issuer         = env.oidc_issuer();
        config.jwks_uri       = env.oidc_jwks_uri();
        config.audience       = env.oidc_audience();
        config.username_claim = env.oidc_username_claim();
        config.roles_claim    = env.oidc_roles_claim();
        oidc_verifier_        = std::make_unique<ecf::service::auth::OidcVerifier>(std::move(config));
        if (oidc_verifier_->enabled()) {
            LOG(ecf::Log::MSG, "HttpServer: in-server OIDC verification enabled (issuer=" << env.oidc_issuer() << ")");
        }
    }

    // A port that cannot be listened on stops the server, as for the TCP/IP server
    ecf::open_listening_socket(acceptor_, boost::asio::ip::tcp::endpoint(env.tcp_protocol(), env.port()));

    do_accept();
}

void HttpServer::handle_terminate(bool terminate) {
    if (terminate) {
        if (server_->debug()) {
            std::cout << "   <-- HttpServer exiting server via terminate()" << std::endl;
        }

        boost::asio::post(io_, [this]() {
            server_->handle_terminate();
            acceptor_.close();
            io_.stop();
        });
    }
}

void HttpServer::do_accept() {
    acceptor_.async_accept(io_, [this](boost::beast::error_code ec, boost::asio::ip::tcp::socket socket) {
        on_accept(ec, std::move(socket), this->server_);
    });
}

void HttpServer::on_accept(boost::beast::error_code ec, boost::asio::ip::tcp::socket socket, BaseServer* server) {
    if (ec) {
        log_error("HttpServer::on_accept", ec);
        // Terminate the server
        return;
    }
    else {
        // Create a new session (and thus, implicitly, a new strand) to process the connection
        std::make_shared<HttpSession>(std::move(socket), this)->run();
    }

    // Accept another connection
    do_accept();
}
